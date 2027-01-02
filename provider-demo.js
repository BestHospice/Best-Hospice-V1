'use strict';
(() => {
  const operations = 'provider-dashboard-home.html';
  const intelligence = section => 'provider-intelligence.html#' + encodeURIComponent(section);
  const sample = html => '<p class="sample-label">ILLUSTRATIVE EXAMPLE · NOT LIVE DATA</p>' + html;
  const cards = items => '<div class="cards">' + items.map(([value,label]) => '<div class="card"><strong>'+value+'</strong><span>'+label+'</span></div>').join('')+'</div>';
  const chapters = [
    {id:'start',title:'Find your way around',question:'Where should I go first?',
      example:sample('<div class="two"><div class="card"><h3>Dashboard home</h3><p>Follow up on referrals. Use Practice Management for your listing, coverage and account.</p></div><div class="card"><h3>Market Intelligence</h3><p>Understand your referral activity and available public hospice data.</p></div></div>'),
      steps:['Sign in with your provider account. Check the location name before reviewing or changing anything.','Use the Location selector when your account manages more than one location. Add a location requires verification of its configured email address.','Choose Referrals for daily follow-up. Swipe through Insights & reports or use the arrows to find your tools.'],
      meaning:'Each location has its own records and coverage. A location switch changes the context you are reviewing.',link:operations},
    {id:'leads',title:'Referrals and follow-up',question:'Who has Best Hospice sent to my location?',
      example:sample('<p><strong>Example referral A</strong> · No patient details in this demo</p><label for="demo-status">Try changing its status</label><select id="demo-status"><option>New</option><option>Contacted</option><option>Qualified</option><option>Admitted</option><option>Not a fit</option><option>No response</option></select><p id="status-note" role="status">Sample status: New. Nothing is saved to your account.</p>'),
      steps:['Choose Referrals on Dashboard home. Select All dates or open Search & filter dates to narrow the list.','Review the referral and contact the family through your usual process.','Record the current Client Status so your team and the activity dashboard reflect your follow-up.'],
      meaning:'Referrals sent counts distinct family requests, not the number of alert emails. A referral does not mean a patient has been admitted.',link:operations+'#leads'},
    {id:'overview',title:'Overview: understand your activity',question:'What happened to the family requests matched to us?',
      example:sample('<label for="demo-period">Try a reporting period</label><select id="demo-period"><option value="30">30 days</option><option value="90">90 days</option><option value="all">All time</option></select><div id="period-cards"></div><p>Current status follows where each referral stands now, even if your team changed it later.</p>'),
      steps:['Open Market Intelligence → Overview, then View referral activity.','Choose 30 days, 90 days, or All time. All time can reveal referrals from before the current reporting window.','Read Families matched, Referrals sent, and the current-status breakdown together. Follow up on referrals still marked New.'],
      meaning:'These are your Best Hospice records only. They are not your agency’s total business or a comparison with other providers. Missing activity and missing public CMS data are separate issues.',link:intelligence('Overview')},
    {id:'market',title:'My Market: your service footprint',question:'Which hospices serve the same CMS-reported ZIP codes?',
      example:sample(cards([['10','Your CMS service ZIPs'],['4','Other overlapping hospices']])+'<p>Example ZIP A: 3 other hospices<br>Example ZIP B: 1 other hospice</p>'),
      steps:['Open My Market → View market insights. Check your CMS profile and the source release date.','Review your service footprint and the hospices sharing those ZIP codes.','Use ZIP Code Overlap to see how many other hospices CMS reports in each ZIP.'],
      meaning:'This describes geographic overlap, not patient demand or market share. Your Best Hospice Coverage settings and the CMS-reported service footprint come from different sources.',cms:true,link:intelligence('My Market')},
    {id:'competitors',title:'Competitors: read the overlap',question:'What do the two footprint percentages actually mean?',
      example:sample('<p>Your sample hospice serves <strong>10 ZIPs</strong>. Example Hospice B serves <strong>20 ZIPs</strong>.</p><label for="shared-zips">Try changing the shared ZIP count</label><input id="shared-zips" type="range" min="0" max="10" value="6"><output id="overlap-result" for="shared-zips" aria-live="polite"></output><p>Your footprint</p><div class="meter"><span id="your-bar"></span></div><p>Their footprint</p><div class="meter"><span id="their-bar"></span></div><details><summary>Show the calculation</summary><p id="overlap-math"></p></details>'),
      steps:['Open Competitors → View competitor insights. The list is ordered by shared CMS service ZIPs.','Use the search field to find a hospice by name, CCN (Medicare certification number), city, or state. Office ZIP describes its address, not its full service area.','Read Shared ZIPs alongside both footprint percentages. Select Compare for a measure-by-measure view.'],
      meaning:'Sharing 6 of your 10 ZIPs is 60% of your footprint, but only 30% of a competitor’s 20 ZIPs. Neither percentage is market share, patient volume, referral relationships, or an overall quality ranking.',cms:true,link:intelligence('Competitors')},
    {id:'compare',title:'Compare: look measure by measure',question:'How do we read a head-to-head comparison responsibly?',
      example:sample('<div class="table-scroll"><table><caption>Fictional comparison — not an actual CMS measure</caption><thead><tr><th>Example measure</th><th>Your hospice</th><th>Hospice B</th><th>Direction</th></tr></thead><tbody><tr><td>Illustrative percentage</td><td>80%</td><td>75%</td><td>Higher is favorable</td></tr><tr><td>Another measure</td><td>Unavailable</td><td>Available</td><td>No comparison</td></tr></tbody></table></div><p>A missing value stays unavailable. It is not treated as zero.</p>'),
      steps:['Select Compare beside a hospice in Competitors. Review its identity and the shared service area first.','Read each CMS-published value and its comparison. The favorable direction depends on the measure; a larger number is not always better.','Use Back to competitors to return to the list. Read the source and measurement-period notes before drawing conclusions.'],
      meaning:'The summary counts measures with favorable values on each side. It is not a score, overall winner, or clinical-quality verdict. Comparisons need compatible published data.',cms:true,link:intelligence('Competitors')},
    {id:'quality',title:'Quality: put published values in context',question:'Which measures are strengths, and which deserve a closer look?',
      example:sample('<div class="two"><div class="card"><h3>Reported by CMS</h3><p>The published measure and its measurement period.</p></div><div class="card"><h3>Best Hospice comparison</h3><p>How that value compares with available overlapping-hospice data.</p></div></div><details><summary>What is a median?</summary><p>The middle value after comparable values are put in order. It is a reference point, not a target or a rating.</p></details>'),
      steps:['Open Quality → View quality insights. Read the CMS Hospice Care Index separately from the counts of comparison results.','Review CMS-measured performance, overlapping-hospice medians, and the number of comparable hospices.','Use Key relative strengths and Areas to review as discussion starters. Check source dates, measurement periods, and missing values.'],
      meaning:'The CMS Hospice Care Index is published by CMS; it is not a Best Hospice rating. Public data can lag current operations. Caregiver-experience information appears only when available.',cms:true,link:intelligence('Quality')},
    {id:'changes',title:'What’s Changed: release history',question:'Did the public hospice roster change between releases?',
      example:sample('<div class="card"><h3>Only one recorded release?</h3><p>There is not enough history for a change comparison yet. That does not mean nothing changed in the market.</p></div>'),
      steps:['Look for What’s Changed within Competitors when available.','Check the two release dates being compared.','Review reported roster or footprint changes as public-data updates, and verify them before acting.'],
      meaning:'Change history requires two recorded CMS releases. A change in a published roster is not proof that a business opened or closed on that date.',cms:true,link:intelligence('Competitors')},
    {id:'performance',title:'Performance: explore an estimate',question:'What assumptions are behind the ROI numbers?',
      example:sample('<div class="card"><h3>Inputs, not a forecast</h3><p>Converted clients · Revenue per client · Average months per client · Subscription months</p></div><p>Changing an assumption changes the estimate. Check it against your own financial records.</p>'),
      steps:['Open More tools on Dashboard home, then choose Performance & ROI.','Enter your actual converted-client count and realistic revenue and duration assumptions, then select Calculate ROI.','Review the subscription period and rate used in the calculation. Treat the result as a planning estimate.'],
      meaning:'Potential revenue assumes every lead converts. It is not earned revenue. The calculator is not an accounting statement and does not establish your actual profit or include every care-delivery cost.',link:operations+'#performance'},
    {id:'listing',title:'Listing & Coverage: stay accurate',question:'Can families reach us, and are we matching the right areas?',
      example:sample('<div class="two"><div class="card"><h3>Listing</h3><p>Keep your contact and public listing information current.</p></div><div class="card"><h3>Coverage</h3><p>Choose radius, ZIP codes, or both for Best Hospice matching.</p></div></div>'),
      steps:['In Practice Management → Business settings → Listing details, review the editable contact and listing fields. Ask support to change the business name, primary email, or care type.','In Coverage, select Radius only, ZIP codes only, or Both. Radius is measured from the listing address.','Select Save coverage after editing. With Both, a match can fall inside the radius OR match a listed service ZIP.'],
      meaning:'Keep at least one coverage method active. These settings affect Best Hospice matching; they do not update the public CMS service-area dataset.',link:operations+'#practice/listing'},
    {id:'billing',title:'Billing: check your location’s account',question:'Where do I see the subscription status?',
      example:sample(cards([['$150','Monthly Partner price per location']])+'<p>The actual Billing page shows your account’s subscription status. This demo cannot enroll or charge you.</p>'),
      steps:['Select the correct location, then open Practice Management → Subscription & billing.','Review the subscription status and rate shown for that location.','Use the available subscription-management control for your existing account. Review the terms and any checkout details before confirming a paid action.'],
      meaning:'Membership is optional and covers analytics and reports. Care requests are free. Paying does not change matching or when your team is notified.',link:operations+'#practice/billing'},
    {id:'more',title:'Testimonial, Job Seekers & your routine',question:'What else is here, and what should I check regularly?',
      example:sample('<div class="card"><h3>A simple routine</h3><p><strong>Daily:</strong> Review new referrals and update statuses.</p><p><strong>Weekly:</strong> Review activity and confirm coverage.</p><p><strong>When public data updates:</strong> Review market and quality information.</p></div>'),
      steps:['Use More tools → Testimonial to share your experience with Best Hospice. Submissions are reviewed before publication.','Use Job Seekers to review caregiver job inquiries in your service area and the Actively Hiring setting. These are job inquiries, not patient referrals.','Provider Tools offers resource links. Return to this walkthrough any time from More tools → Guided tour.'],
      meaning:'Home-care accounts can use their own referral activity and practice settings. Hospice-specific CMS sections depend on care type, a verified location match, and available data; missing data is not a zero score.',link:operations}
  ];
  const get = id => document.getElementById(id);
  let current = 0;
  const buttons = chapters.map((chapter,index) => {
    const button = document.createElement('button');
    button.type = 'button'; button.textContent = (index+1)+'. '+chapter.title;
    button.addEventListener('click',()=>show(index,true));
    get('chapters').appendChild(button); return button;
  });
  function show(index,focus=false) {
    current = Math.max(0,Math.min(chapters.length-1,index));
    const chapter = chapters[current];
    buttons.forEach((button,i)=>{if(i===current)button.setAttribute('aria-current','step');else button.removeAttribute('aria-current');});
    get('step').textContent = 'PORTAL WALKTHROUGH / '+(current+1)+' OF '+chapters.length;
    get('chapter-title').textContent = chapter.title;
    get('question').textContent = chapter.question;
    get('example').innerHTML = chapter.example;
    get('instructions').replaceChildren(...chapter.steps.map(text=>{const li=document.createElement('li');li.textContent=text;return li;}));
    get('meaning').textContent = chapter.meaning;
    get('availability').textContent = chapter.cms ? 'Hospice CMS feature: your live portal may not show this section until the location is matched and source data is available.' : 'In the live portal, sign in and select your location. Select Dashboard home to return to your tools.';
    get('live-link').href=chapter.link;
    get('previous').disabled=current===0;
    get('next').textContent=current===chapters.length-1?'Start again ↺':'Next →';
    get('progress').textContent='Step '+(current+1)+' of '+chapters.length;
    history.replaceState(null,'','#'+chapter.id);
    if(get('demo-status'))get('demo-status').addEventListener('change',e=>{get('status-note').textContent='Sample status: '+e.target.value+'. Nothing is saved to your account.';});
    if(get('demo-period')) {
      const update=()=>{const values={30:[8,6],90:[18,15],all:[32,28]}[get('demo-period').value];get('period-cards').innerHTML=cards([[values[0],'Families matched'],[values[1],'Referrals sent']]);};
      get('demo-period').addEventListener('change',update);update();
    }
    if(get('shared-zips')) {
      const update=()=>{const n=Number(get('shared-zips').value);get('overlap-result').textContent=n+' shared ZIPs = '+n*10+'% of your footprint and '+n*5+'% of theirs.';get('your-bar').style.width=n*10+'%';get('their-bar').style.width=n*5+'%';get('overlap-math').textContent=n+' ÷ 10 × 100 = '+n*10+'%. '+n+' ÷ 20 × 100 = '+n*5+'%.';};
      get('shared-zips').addEventListener('input',update);update();
    }
    if(focus) {
      get('chapter-title').focus();
      if(window.innerWidth<=760)get('chapter-title').scrollIntoView({block:'start'});
    }
  }
  function fromHash(){const index=chapters.findIndex(c=>'#'+c.id===location.hash);show(index<0?0:index);}
  get('previous').addEventListener('click',()=>show(current-1,true));
  get('next').addEventListener('click',()=>show(current===chapters.length-1?0:current+1,true));
  window.addEventListener('hashchange',fromHash);
  fromHash();
})();
