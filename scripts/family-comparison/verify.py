"""Independently compute the expected public results from the archived CSVs.
Usage: python3 scripts/family-comparison/verify.py ARCHIVE OUTSIDE_WEBSITE.json
The output is also the offline ZIP lookup for the private review page.
"""
import collections
import datetime
import json
import re
import sys
from pathlib import Path
from build import CCN, METRICS, read


def require(condition, message):
    if not condition:
        raise ValueError(message)


def compile_release(source):
    manifest = json.loads((source / 'manifest.json').read_text())
    require(manifest['source'] == 'hospice' and manifest['status'] == 'complete'
            and source.name == manifest['releaseKey'], 'Expected complete hospice archive')
    offices = {}
    for row in read(source, manifest, 'general'):
        code = row[CCN]
        require(code and code not in offices, 'Duplicate or missing CMS certification')
        offices[code] = dict(ccn=code, name=row['Facility Name'], city=row['City/Town'],
                             state=row['State'], zip=row['ZIP Code'], stars=None, recommend=None)
    areas = collections.defaultdict(list)
    excluded = 0
    for row in read(source, manifest, 'zip'):
        code, zipcode = row[CCN], row['ZIP Code']
        if code not in offices:
            excluded += 1
            continue
        require(re.fullmatch('[0-9]{5}', zipcode) and zipcode != '00000', 'Invalid service ZIP')
        require(row['State'] == offices[code]['state'], 'State mismatch')
        require(code not in areas[zipcode], 'Duplicate area')
        areas[zipcode].append(code)
    periods, seen = {}, set()
    for row in read(source, manifest, 'cahps_provider'):
        metric = row['Measure Code']
        if metric not in METRICS:
            continue
        code = row[CCN]
        require((code, metric) not in seen, 'Duplicate score')
        seen.add((code, metric))
        item = offices[code]
        require((row['Facility Name'], row['State'], row['City/Town']) ==
                (item['name'], item['state'], item['city']), 'Facility identity mismatch')
        key = 'stars' if metric == 'SUMMARY_STAR_RATING' else 'recommend'
        column, minimum, maximum = METRICS[metric]
        if row[column] == 'Not Available':
            continue
        value = int(row[column])
        require(minimum <= value <= maximum, 'Out of range')
        item[key] = value
        start, end = [datetime.datetime.strptime(part.strip(), '%m/%d/%Y').date().isoformat()
                      for part in row['Date'].split('-')]
        dates = dict(start=start, end=end)
        require(start <= end and dates == periods.setdefault(key, dates), 'Inconsistent periods')
    require(len(seen) == len(offices) * 2, 'Missing measures')
    included = {code for codes in areas.values() for code in codes}
    offices = {code: offices[code] for code in sorted(included)}
    print('Excluded ZIP rows without a roster match', excluded)
    print('Matched certifications, service ZIPs, relationships', len(offices), len(areas), sum(map(len, areas.values())))
    groups = collections.Counter()
    for zipcode, codes in areas.items():
        both = sum(all(offices[c][k] is not None for k in periods) for c in codes)
        shared = max(sum(offices[c][k] is not None for c in codes) for k in periods)
        kind = 'both' if both >= 2 else 'one measure' if shared >= 2 else 'single' if len(codes)==1 else 'no shared measure'
        if not groups[kind]:
            print(kind, zipcode)
        groups[kind] += 1
    print(groups)
    return dict(release=source.name, periods=periods, offices=offices, areas=areas)


if __name__ == '__main__':
    Path(sys.argv[2]).write_text(json.dumps(compile_release(Path(sys.argv[1])), separators=(',', ':')))
