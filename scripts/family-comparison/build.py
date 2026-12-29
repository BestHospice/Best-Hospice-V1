"""Build an offline family comparison from a verified CMS hospice snapshot.
Usage: python3 scripts/family-comparison/build.py reports/cms-archive/hospice/2026-11-05 "Tucson" AZ /tmp/preview.html
"""
import csv
import gzip
import hashlib
import html
import io
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from string import Template

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CCN = 'CMS Certification Number (CCN)'
METRICS = {'RECOMMEND_TBV': ('Score', 0, 100), 'SUMMARY_STAR_RATING': ('Star Rating', 1, 5)}


def read(source, manifest, key):
    entry = manifest['files'][key]
    raw = gzip.decompress((source / (key + '.csv.gz')).read_bytes())
    if hashlib.sha256(raw).hexdigest() != entry['sha256Raw']:
        raise ValueError('Archive checksum mismatch for ' + key)
    reader = csv.DictReader(io.StringIO(raw.decode('utf-8-sig')))
    if reader.fieldnames != entry['headers']:
        raise ValueError('Unexpected columns for ' + key)
    count = 0
    for row in reader:
        count += 1
        yield row
    if count != entry['rowCount']:
        raise ValueError('Incomplete file ' + key)


def label(name):
    words = {'LLC', 'PLLC', 'TMC', 'BAYADA', 'LP', 'VNA'}
    return ' '.join(w if w in words else w.capitalize() for w in name.split())


def period(value):
    a, b = [datetime.strptime(t.strip(), '%m/%d/%Y') for t in value.split('-')]
    if a >= b:
        raise ValueError('Invalid survey period')
    return a.strftime('%b %Y') + ' to ' + b.strftime('%b %Y')


def build(source, city, state):
    manifest = json.loads((source / 'manifest.json').read_text())
    if manifest['source'] != 'hospice' or manifest['status'] != 'complete' or manifest['releaseKey'] != source.name:
        raise ValueError('Expected a complete hospice release')
    offices = {}
    for row in read(source, manifest, 'general'):
        if (row['City/Town'].casefold(), row['State']) != (city.casefold(), state):
            continue
        if not row[CCN] or row[CCN] in offices:
            raise ValueError('Missing or duplicate certification')
        offices[row[CCN]] = {'name': row['Facility Name'], 'zip': row['ZIP Code']}
    periods = {}
    for row in read(source, manifest, 'cahps_provider'):
        item = offices.get(row[CCN])
        key = row['Measure Code']
        if item is None or key not in METRICS:
            continue
        if item['name'] != row['Facility Name'] or row['State'] != state or row['City/Town'].casefold() != city.casefold():
            raise ValueError('Inconsistent agency identity')
        if key in item or periods.setdefault(key, row['Date']) != row['Date']:
            raise ValueError('Multiple results or periods for ' + key)
        column, low, high = METRICS[key]
        raw = row[column]
        if raw == 'Not Available':
            item[key] = None
        elif raw.isdigit() and low <= int(raw) <= high:
            item[key] = int(raw)
        else:
            raise ValueError('Unexpected CMS value for ' + key)
    if len(offices) < 2 or set(periods) != set(METRICS):
        raise ValueError('Too few agencies or no survey period')
    options, rows, complete, labels = [], [], [], set()
    for i, item in enumerate(sorted(offices.values(), key=lambda x: x['name'])):
        rec, stars = (item.get(k) for k in METRICS)
        if rec is not None and stars is not None:
            complete.append(i)
        name = html.escape(label(item['name']))
        local = html.escape(item['zip'])
        if (name, local) in labels:
            raise ValueError('Indistinguishable office labels')
        labels.add((name, local))
        options.append(f'<option value="{i}">{name} ({local})</option>')
        percent = 'Unavailable' if rec is None else f'{rec}%'
        rating = 'Unavailable' if stars is None else f'{stars}/5'
        rows.append(f'<tr><th scope="row">{name}<small>Office ZIP {local}</small></th><td>{rating}</td><td>{percent}</td></tr>')
    if len(complete) < 2:
        raise ValueError('Too few complete surveys for the example pair')
    slug = re.sub('[^a-z0-9]+', '-', city.lower()).strip('-') + '-' + state.lower()
    guide = json.loads((ROOT / 'data/arizona-care-guides.json').read_text()).get(slug)
    if not guide:
        raise ValueError('Review the local guide and request link before including this city')
    home = (ROOT / 'index.html').read_text()
    mark = re.search(r'<span class="brand-mark".*?(<svg.*?</svg>)', home).group(1)
    return Template((HERE / 'preview.html.in').read_text()).substitute(
        city=html.escape(city), state=html.escape(state), slug=slug, mark=mark,
        intro=html.escape(guide['intro']), count=len(offices), options=''.join(options),
        first=complete[0], second=complete[1], rows=''.join(rows),
        release=datetime.strptime(source.name, '%Y-%m-%d').strftime('%B %Y'),
        stars=period(periods['SUMMARY_STAR_RATING']), rec=period(periods['RECOMMEND_TBV']))


if __name__ == '__main__':
    folder, city, state, dest = sys.argv[1:]
    Path(dest).write_text(build(Path(folder), city, state))
