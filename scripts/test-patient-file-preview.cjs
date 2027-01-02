const { chromium }=require('playwright'), assert=require('node:assert/strict'),fs=require('node:fs');
const html=fs.readFileSync(require('node:path').join(__dirname,'..','patient-files-demo.html'),'utf8');
(async()=>{
 const browser=await chromium.launch({channel:'chrome',headless:true});
 try{
 for(const width of [390,320,768,1280]){
  const pg=await browser.newPage({viewport:{width,height:900},deviceScaleFactor:1}),errors=[];
  pg.setDefaultTimeout(3500);
  pg.on('pageerror',e=>errors.push(e.message));
  await pg.route('**/*',r=>{errors.push('network request');return r.abort()});
  await pg.route('https://demo.invalid/',r=>r.fulfill({contentType:'text/html',body:'<iframe sandbox="allow-scripts" style="display:block;border:none;width:100%;height:100vh"></iframe><style>body{margin:0}</style>'}));
  await pg.goto('https://demo.invalid/');
  await pg.locator('iframe').evaluate((el,h)=>el.srcdoc=h,html);
  const page=pg.frames()[1];await page.locator('[data-file="104"]').waitFor();
  const shot=async name=>{if(width===390&&process.env.PREVIEW_DIR){await pg.waitForTimeout(220);await pg.screenshot({path:process.env.PREVIEW_DIR+'/'+name+'.png'})}};
  await shot('Files');
  await page.click('[data-file="104"]');
  const check=()=>page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth);
  assert.ok(await check());
  assert.equal(await page.locator('.event:visible').count(),3);
  assert.match(await page.innerText('#content'),/Notice of Election[\s\S]+Jan 5[\s\S]+Non-covered items addendum[\s\S]+Jan 5/);
  await shot('January-5');
  assert.equal(await page.evaluate(()=>tasks({ ...charts[104],effective:'2026-09-30'}).some(t=>t.name.includes('addendum'))),false);
  assert.equal(await page.evaluate(()=>tasks(charts[104]).find(x=>x.name==='Initial RN assessment').when),'2027-01-02');
  assert.equal(await page.evaluate(()=>tasks(charts[102]).find(x=>x.name==='Updated addendum').when),'2027-01-04');
  assert.equal(await page.evaluate(()=>tasks(charts[101]).find(x=>x.name.includes('Face-to-face')).when),'2027-02-17');
  assert.equal(await page.evaluate(()=>tasks({...charts[102],discharge:'2027-01-01'}).filter(x=>x.name.startsWith('HOPE')).length),3);
  await page.click('#done');assert.equal(await page.innerText('#done'),'Reopen');
  for(const d of await page.locator('#content details').all()){
   await d.locator('summary').click();await d.evaluate(el=>el.scrollIntoView());assert.ok(await check());
   if((await d.innerText()).startsWith('Election and documents'))await shot('Documents');
   if((await d.innerText()).startsWith('Clinical review'))await shot('Clinical');
   if((await d.innerText()).startsWith('All deadlines'))await shot('Recorded');
  }
  if(width<=740)await page.click('#back');
  await page.fill('#query','Brooks');await page.click('[data-file="103"]');
  assert.equal(await page.locator('#content .event').count(),0);
  if(width<=740)await page.click('#back');
  await page.fill('#query','');await page.selectOption('#sort','name');
  assert.equal(await page.locator('.entry').first().getAttribute('data-file'),'103');
  await page.click('[data-filter=due]');assert.equal(await page.locator('.entry').count(),1);
  await page.click('.org summary');await page.locator('.org').evaluate(el=>el.scrollIntoView());await shot('Safeguards');
  await page.selectOption('#state','other');assert.match(await page.innerText('#stateNote'),/No reviewed/);
  await page.selectOption('#state','AZ');assert.match(await page.innerText('#stateNote'),/Arizona/);assert.ok(await check());
  assert.deepEqual(errors,[]);await pg.close();console.log('PASS',width);
 }
 }finally{await browser.close()}
})().catch(err=>{console.error(err);process.exitCode=1});
