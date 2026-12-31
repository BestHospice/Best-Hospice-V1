'use strict';
// These checks are local workflow samples. They do not reconstruct a CMS score.
// Stable keys protect open assignments. Saved snapshots keep their own definitions.
(function () {
  function task(key,title,owner,source,question,trial,numerator,denominator,definition) {
    return {key,title,owner,source,question,check:source+' '+question,trial,numerator,denominator,definition};
  }
  const library = {
    H_011_01_OBSERVED: [
      'CMS looks for in-person RN or medical social worker visits on at least two of the last three days of an eligible stay. Counting individual visits below answers a different question about scheduling.',
      task('base','Check five final-days visits','Visit scheduler',
        'On the schedule, find the last five RN or medical social worker visits planned in a patient’s final three days.',
        'Does a signed note confirm an in-person visit on the agreed day?',
        'Ask the team about any visit you couldn’t confirm. If no one was available, name a backup at the next handoff.',
        'Visits with matching notes','planned visits checked','Skip visits declined or no longer needed. For a rescheduled visit, use only the final date.'),
      task('preferences','Why did the visit change?','Nursing supervisor',
        'Open the schedule history for the last five visits changed in the final three days of life.',
        'Does the note say why the plan changed?',
        'If a reason is missing, ask the scheduler to use the existing reason field at the next change.',
        'Changes with a reason','visit changes checked','A family declining a visit is a documented reason. Count each change once.'),
      task('backup','Verify backup coverage for open visits','Visit scheduler',
        'Find the last five final-days visits that needed a replacement. Open the shift log.',
        'Did a replacement accept the visit before it was due?',
        'If no one accepted, ask the shift lead to read back the backup name and time at handoff.',
        'Accepted before due time','visits needing a backup','Check for a name and acceptance time. Skip visits no longer wanted or needed.')
    ],
    H_012_02_OBSERVED: [
      'A long gap between nursing visits can prompt a review of cancellations. A gap alone cannot tell you what happened.',
      task('base','Did a canceled visit get a new date?','Visit scheduler',
        'Open the last five canceled nursing visits that still needed a new date.',
        'Does the call log show the family agreed to a new date?',
        'If dates are missing, give one scheduler the open list at the next huddle and agree who will confirm each date.',
        'New dates agreed','cancellations needing a new date','Skip visits the patient or family declined without wanting another date.'),
      task('handoff','Check who took over at shift change','Nursing supervisor',
        'Open the last five nursing visits awaiting coverage at shift change.',
        'Does the handoff log say who accepted each visit?',
        'If any are unassigned, ask the incoming lead to confirm the name before the next handoff ends.',
        'Visits accepted','open visits handed over','Count each visit at its first handoff only.'),
      task('records','Is a signed visit missing from the schedule?','Records coordinator',
        'Open the last five signed nursing notes from days your schedule flagged as gaps.',
        'Does the visit log also show the visit on that date?',
        'If a date differs, trace one entry with the records lead before changing the schedule.',
        'Matching dates','signed notes checked','Allow the usual posting time. Count each signed visit once.')
    ],
    H_008_01_OBSERVED: [
      'An overall admission score cannot identify which step needs attention. Start with one item your team already documents.',
      task('base','Was the pain screen recorded?','Admissions nurse',
        'Open the last five completed initial nursing assessments where pain screening applied.',
        'Is the pain screening result recorded in the assessment?',
        'For blanks, check the original note with the nurse. If the field was overlooked, point it out at the next intake huddle.',
        'Results recorded','assessments checked','A blank entry does not prove care was missed. Use only records where the item applied.'),
      task('ownership','Who will finish an open intake item?','Intake coordinator',
        'Open the shift log. Find the last five unfinished admission items handed to another shift.',
        'Is there a name and a time to check back?',
        'If either is missing, ask the receiving lead to confirm both at the next handoff.',
        'Items with both details','items handed over','Count each item at its first handoff.'),
      task('entry','Do the two admission entries agree?','Quality coordinator',
        'Open the last five admissions with a pain screening result in the original note.',
        'Does the intake form show the same result?',
        'If the entries differ, walk through one example with the intake lead to see where the value changed.',
        'Matching results','admissions checked','Use the same assessment time. A blank intake field is not a match.')
    ],
    H_012_00_OBSERVED: [
      'The Hospice Care Index combines ten indicators. Pick a component before deciding which workflow to review.',
      task('base','Did changed visits get confirmed?','Quality lead',
        'Use this only if nursing gaps stand out. Open the last five nursing visits moved to a new time.',
        'Does the scheduling log show that someone confirmed the new time with the family?',
        'If a time went unconfirmed, have the scheduler check the next day’s changes before signing off.',
        'New times confirmed','rescheduled visits checked','Skip cancellations with no replacement needed. This is a local scheduling check.'),
      task('components','Which indicators can we compare?','Quality lead',
        'Open the two latest published index reports. Put the ten indicator rows side by side.',
        'Does each row have values for two different periods using the same definition?',
        'Choose one comparable row to discuss. If none qualify, wait for a new reporting period.',
        'Comparable indicators','indicators checked','Include missing rows in the total. A repeated period is not new data.'),
      task('followup','Did the team report back?','Meeting facilitator',
        'Open the last quality meeting notes. Find up to five index reviews due by today.',
        'Did the assigned person bring back a finding?',
        'For each missing finding, agree on one question and a new return date at the meeting.',
        'Findings received','reviews due','Skip items that are not due yet.')
    ],
    H_012_03_OBSERVED: [
      'An early live discharge does not show whether admission was appropriate. Use the team’s early discharge list to check communication.',
      task('base','Were intake questions answered?','Admissions lead',
        'From the early live discharge list, open the last five intake notes with a family question about services.',
        'Is an answer recorded by the first follow-up or discharge, whichever came first?',
        'If the same question went unanswered twice, add the answer to the next intake conversation.',
        'Questions answered','intake questions checked','Use the first service question in each note. Respect decisions to leave hospice.'),
      task('reasons','Is the reason for leaving clear?','Admissions coordinator',
        'Open the last five early live discharge summaries and their discharge log entries.',
        'Does the reason in the log match the summary?',
        'If a reason is unclear, ask the coordinator to reconcile one example at closeout.',
        'Matching reasons','discharges checked','Missing reasons are unconfirmed. This only checks documentation.'),
      task('contact','Who could the family call?','Care coordinator',
        'Find the last five early live discharges with an open question and requested follow-up.',
        'Do the closing notes show the family received a contact number?',
        'If a number was missing, point it out on the closing instructions at the next handoff.',
        'Contact numbers shared','discharges needing follow-up','Exclude declined follow-up. Count each discharge once.')
    ],
    H_012_04_OBSERVED: [
      'A late live discharge can mean a change in support. Check the next contact without assuming why hospice care ended.',
      task('base','Did the family know who would call next?','Care coordinator',
        'Open the last five late live discharge plans that called for a follow-up call.',
        'Did the family receive both a caller’s name and an expected call time?',
        'If either was missing, have the coordinator confirm both before the next handoff.',
        'Both details shared','planned calls checked','Use the first planned call per transition. Skip calls the family declined.'),
      task('receipt','Did the next team get the handoff?','Transition coordinator',
        'Open the last five late live discharge transfers requiring confirmation. Check the secure transfer log.',
        'Did the receiving team acknowledge receipt?',
        'If receipt is unclear, assign one coordinator to check the open transfer list through the approved channel.',
        'Receipts confirmed','transfers checked','A sent message alone is not a receipt. Skip transfers without a receiving team.'),
      task('pending','Who owns the next step?','Care coordinator',
        'Find the last five unresolved questions recorded at late live discharge.',
        'Does the transition note name the person responsible and a response date?',
        'If either detail is missing, read the open item back to the transition lead at handoff.',
        'Questions with both details','questions checked','Count each question once even if it appears in multiple notes.')
    ],
    H_012_09_OBSERVED: [
      'Weekend nursing minutes do not tell you how quickly callers got help. Check the on-call log before drawing conclusions about staffing.',
      task('base','Were weekend calls returned on time?','On-call lead',
        'Open the weekend call log. Find the last five callbacks with an agreed time that has passed.',
        'Was a return call logged by the promised time?',
        'If a call ran late, check who held the phone. If a visit delayed the call, test a backup caller for that shift.',
        'Calls made on time','promised callbacks due','Count the first return attempt. This does not establish that the caller was reached. Skip entries with no promised time.'),
      task('friday','Who took the open weekend visits?','Weekend supervisor',
        'Open Friday’s handoff list. Check up to five weekend visits that still needed coverage.',
        'Did the weekend lead record who accepted the visit?',
        'If names are missing, read back the open assignments before the Friday team signs off.',
        'Visits accepted','open visits handed over','Use the latest Friday with open visits. Skip canceled visits.'),
      task('changes','Did the family agree to the weekend change?','Visit scheduler',
        'Find the last five weekend visits moved to a different time. Open the scheduling notes.',
        'Did the family agree to the new time before the visit?',
        'If confirmations are missing, give one scheduler the changed times to confirm at handoff.',
        'Changes confirmed','weekend time changes','Exclude cancellations and visits no longer wanted.')
    ],
    H_012_10_OBSERVED: [
      'This index indicator differs from the two-day visit measure. Use a recent schedule change to check how staff handled requests near death.',
      task('base','Who accepted the changed visit?','Clinical coordinator',
        'Open the last five visits changed in the final three days of life that still needed a staff member.',
        'Does the schedule show who accepted the revised visit?',
        'If an assignment is blank, ask the receiving lead to read back the name at the next change of shift.',
        'Visits accepted','revised visits checked','Skip visits no longer wanted or needed. Count each visit once.'),
      task('requests','Did the caller get an answer?','Clinical coordinator',
        'Open the last five calls requesting a visit in the final three days of life.',
        'Does the call note say what the team told the caller would happen next?',
        'If the next step is unclear, ask the person returning the next call to record the agreed plan.',
        'Responses documented','visit requests checked','An offer the caller declined still counts as a response. A voicemail alone does not.'),
      task('cancellations','Was the cancellation explained?','Care coordinator',
        'Open the schedule history for the last five canceled visits in the final three days of life.',
        'Does the note give a reason for the cancellation?',
        'If reasons are missing, use the existing scheduling field to record the reason at the next cancellation.',
        'Reasons recorded','cancellations checked','A declined visit is a valid reason. Do not assume a blank means staff were unavailable.')
    ],
    SUMMARY_STAR_RATING: [
      'A star rating combines several parts of the caregiver experience. Pick one question families actually ask.',
      task('base','Could families find the after-hours number?','Patient experience lead',
        'Open the last five welcome call notes for families who wanted after-hours instructions.',
        'Does the note say the caregiver could find the on-call number?',
        'If families had trouble, show where the number appears in the welcome packet on the next call.',
        'Number located','welcome calls checked','Count confirmation from the caregiver. Sending the packet alone is insufficient.'),
      task('contacts','What did families hear about calling at night?','Admissions nurse',
        'Open the last five admission teaching checklists covering the on-call service.',
        'Is there a check mark or note that staff explained how to reach someone at night?',
        'If instructions are frequently blank, walk through one nighttime call example at the next staff meeting.',
        'Instructions documented','checklists checked','Skip declined teaching. A blank field does not establish that teaching was missed.'),
      task('concerns','Did families hear back as promised?','Family services lead',
        'Open the concern log. Find the last five requested updates with an agreed date that has passed.',
        'Was an update shared by that date?',
        'If an update was late, ask one person to check today’s due dates at the morning huddle.',
        'Updates shared on time','updates due','Count the first promised update per concern. Skip entries with no agreed date.')
    ],
    RECOMMEND_TBV: [
      'A recommendation score cannot explain a family’s experience. Check a specific promise or find a practice worth repeating.',
      task('base','Did families know when to expect an update?','Care coordinator',
        'Open the last five family call notes where the team promised another update.',
        'Does the note record both the next step and when the family expected it?',
        'If either detail is missing, finish the next call by repeating what happens next and when.',
        'Calls with both details','calls promising an update','Count each call once. Exclude updates the family declined.'),
      task('strengths','What did families ask us to keep doing?','Patient experience lead',
        'Read the five latest caregiver comments. Look for a specific action someone praised, such as calling before a visit.',
        'Does the comment name something another team member could repeat?',
        'Share one example without identifying details at the next huddle. If none are specific, ask staff for an example.',
        'Comments naming a practice','comments read','Count each comment once. This small sample does not represent every family.'),
      task('updates','Did staff use the preferred way to reach families?','Care coordinator',
        'Open the last five routine family updates with a recorded contact preference.',
        'Did the team use the approved method the family requested?',
        'If the methods differ, check whether the preference changed before asking staff to update the handoff.',
        'Preferences followed','updates checked','Exclude urgent calls and any method the organization does not permit.')
    ]
  };
  // Defaults are for manual selection only. The first check is not always appropriate.
  const guides = {};
  for (const [code,[why,first]] of Object.entries(library)) {
    guides[code]=[why,first.owner,first.check,first.trial,first.numerator,first.denominator,first.definition];
  }
  function options(code) {
    return Object.hasOwn(library,code) ? library[code].slice(1).map(t=>({...t})) : [];
  }
  // Input is one office's eligible, direction-aware comparisons, ordered by
  // share of peers doing better. Never combine periods or certifications.
  function forOffice(plans,tasks) {
    const sameWindow=(a,b)=>a?.ccn===b.ccn && a?.period?.start===b.period.start && a?.period?.end===b.period.end;
    const gap=p=>p.kind==='Investigate' && p.hasNarrow && p.code!=='H_012_09_OBSERVED' && p.value!==p.median;
    const score=(v,p)=>String(v)+(p.unit==='%'?'%':' '+p.unit);
    const reason=p=>p.label+' · '+score(p.value,p)+' vs '+score(p.median,p)+' median across '+p.count+' peers.';
    let count=0;
    return plans.map(p=>{
      const local=tasks.filter(t=>t.code===p.code);
      let hold;
      if(local.some(t=>t.status!=='completed')) hold='A review is already open here. Update it before starting another.';
      else if(local.some(t=>sameWindow(t.snapshot,p))) hold='This office already reviewed this reporting period. See Tasks for the outcome.';
      else if(p.kind==='Strength') hold='This is a relative strength. No corrective task suggested.';
      else if(!gap(p)) hold=p.kind==='Review'?p.note:'Only the broad peer group has enough results. No task suggested.';
      else if(count>=3) hold='Three other measures have higher priority for this office. No additional task suggested.';
      if(hold) return {...p,recommendation:null,hold};
      const related=code=>plans.find(x=>x.code===code && gap(x) && sameWindow(x,p));
      const gaps=related('H_012_02_OBSERVED');
      const finalDays=related('H_011_01_OBSERVED');
      let key='base',other;
      switch(p.code) {
        case 'H_011_01_OBSERVED':
          if(gaps){key='backup';other=gaps;}
          break;
        case 'H_012_02_OBSERVED':
          other=finalDays || related('H_012_10_OBSERVED');
          if(other) key='handoff';
          break;
        case 'H_012_00_OBSERVED':
          // An index alone cannot identify a weak component.
          key='components';break;
        case 'H_012_03_OBSERVED': key='reasons';break;
        case 'H_012_04_OBSERVED': key='receipt';break;
        case 'SUMMARY_STAR_RATING':
          other=related('RECOMMEND_TBV');
          if(other) key='concerns';
          break;
        case 'H_008_01_OBSERVED': key='ownership';break;
      }
      const choice=options(p.code).find(t=>t.key===key);
      if(!choice) return {...p,recommendation:null,hold:'No matching check is available.'};
      count++;
      const why=key==='handoff'?'Both measures involve visits. A handoff log can show whether anyone took responsibility for an open visit.':
        key==='backup'?'Both measures involve visits. Check whether replacements accepted the visits they were offered.':
        key==='components'?'The overall index cannot tell you which part changed. Start with the individual indicators.':'';
      return {...p,hold:null,recommendation:{key,reason:[reason(p),other&&reason(other),why].filter(Boolean).join(' ')}};
    }).sort((a,b)=>Number(!!b.recommendation)-Number(!!a.recommendation));
  }
  function customField(text,min,max) {
    if (typeof text!=='string' || text.trim().length<min || text.length>max ||
        /[\p{Cc}\p{Cf}<>@]|(?:https?:|www\.|\b[\w-]+\.[a-z]{2,}\b)|(?:\d[ .()/-]*){7}|\b(?:DOB|MRN|SSN)\b/iu.test(text))
      throw Error('Use short work instructions only. Remove links, contact information, identifiers and special formatting.');
    return text.trim().replace(/ +/g,' ');
  }
  function select(plan,{taskKey='base',custom}){
    const {recommendation,hold,...base}=plan;
    plan=recommendation?.key===taskKey?{...base,reason:recommendation.reason}:base;
    if(taskKey==='custom'){
      const title=customField(custom?.title,4,80);
      const check=customField(custom?.check,12,450);
      const measured=!!(custom.numerator || custom.denominator);
      const numerator=measured?customField(custom.numerator,3,80):'Items reviewed';
      const denominator=measured?customField(custom.denominator,3,80):'items selected for review';
      return {...plan,taskKey,title,check,numerator,denominator,owner:'Office team',
        trial:'Bring the findings to your team lead before making a change.',
        definition:measured?'Apply the same counting rules to both periods.':'This count tracks completion only.'};
    }
    const choice=options(plan.code).find(t=>t.key===taskKey);
    if (!choice || custom!==undefined) throw Error('Choose a task for this measure.');
    const {key,...details}=choice;
    return {...plan,...details,taskKey:key};
  }
  Object.defineProperties(guides,{options:{value:options},select:{value:select},forOffice:{value:forOffice}});
  Object.defineProperty(guides,'message',{value(plan,due,office) {
    const subject = 'Quality review due ' + due + ' | ' + (plan.taskKey==='custom' ? plan.label : plan.title || plan.label);
    const text = [
      (plan.taskKey==='custom'?'Custom task · ':'')+(plan.title || plan.label),
      office + ' · Please bring your counts and one observation to the team by ' + due + '.',
      ...(plan.reason?['Why check here? '+plan.reason+' These comparisons do not identify a cause.']:[]),
      ...(plan.shared?['CMS combines offices under this certification. Check only this office’s records.']:[]),
      plan.check,
      plan.definition,
      'Report “' + plan.numerator + '” out of “' + plan.denominator + '”. Use fewer if needed. If none qualify, report that instead of a zero rate.',
      plan.trial,
      plan.taskKey==='components'?'Repeat when a different reporting period is published.':
        'If you try a change, repeat the same check after 30 days. Small samples are for discussion only.',
      plan.label + ' · CMS certification ' + plan.ccn + '\n' + plan.evidence,
      'This local check does not calculate a CMS score or explain its cause. Keep details in your approved records. Do not send patient information by email.',
      'Best Hospice and Home Health'
    ].join('\n\n');
    return {subject,text};
  }});
  if (typeof module === 'object' && module.exports) module.exports = guides;
  else window.qualityGuides = guides;
})();
