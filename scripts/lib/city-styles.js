// Combine the existing layers once, in their original cascade order. All URLs
// in these files must be root-relative or data URLs. No generated CSS to sync.
const fs = require('node:fs');
const path = require('node:path');
const sources = [
  'styles/fonts.css',
  'styles/care-options.css',
  'styles-modern.css',
  'styles/main.css',
  'styles/site-theme.css',
  'styles/directory-survey.css',
  'styles/city-care.css'
];

function cityStyles() {
  return sources.map(name => {
    const css = fs.readFileSync(path.resolve(__dirname, '../..', name), 'utf8');
    return css.replace("@import url('/styles/fonts.css');", '');
  }).join('\n');
}

module.exports = { cityStyles };
