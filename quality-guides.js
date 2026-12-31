'use strict';
// The numerator and denominator below are internal process measures. None
// purport to reproduce a CMS score or establish why it changed.
(function () {
  const guides = {
    H_011_01_OBSERVED: [
      'CMS counts eligible stays with an in-person RN or medical social worker visit on at least two of the final three days. A lower score cannot tell us whether families wanted more visits.',
      'Clinical operations lead',
      'Review the last ten eligible stays, or all if fewer. Compare the schedule with completed visits. Separate changes in family wishes or needs from documentation gaps and visits that lost coverage.',
      'If a visit lost coverage at shift change, ask the incoming team to name a backup for each unconfirmed visit. Respect family preferences.',
      'Wanted visits completed', 'planned visits still wanted', 'Count visits during the final three days. Check the reasons for any misses separately.'
    ],
    H_008_01_OBSERVED: [
      'A composite does not identify the admission step that needs attention.',
      'Admissions lead',
      'Check ten recent admissions against applicable assessment steps. Separate a missing entry from a missed assessment. Choose one recurring omission.',
      'If the same step is repeatedly missed, assign an intake reviewer to check it before closing the assessment.',
      'Records with that step confirmed', 'records where the step applied', 'Use the same step in both periods.'
    ],
    H_012_00_OBSERVED: [
      'The same Care Index score can reflect different combinations of ten indicators.',
      'Quality lead',
      'Review the published components first. If visit gaps stand out, check the last ten changes to planned visits. Did anyone confirm a new time with the family?',
      'If the team found unconfirmed changes, have the scheduler record who will confirm each new time. Otherwise choose a more relevant component to investigate.',
      'Rescheduled visits with a confirmed time', 'visits needing rescheduling', 'Use only if the review identifies a scheduling issue. This is not an index component.'
    ],
    H_012_02_OBSERVED: [
      'CMS looks for gaps longer than seven days between nursing visits during hospice stays of at least 30 days. The score alone cannot tell you why a gap occurred.',
      'Nursing operations lead',
      'Check the last ten gaps, or all if fewer. Compare planned visits with cancellations. For visits still wanted, check whether the family confirmed a new date.',
      'If rescheduling stalled, give one person responsibility for confirming the new date with each family.',
      'Visits with a confirmed new date', 'visits requiring a new date', 'Exclude visits no longer wanted or needed.'
    ],
    H_012_03_OBSERVED: [
      'An early live discharge alone does not establish whether admission was appropriate.',
      'Admissions lead',
      'Check the last ten live discharges within seven days of admission. For families who asked about available services, check whether the team answered by the first follow-up.',
      'If expectations were unclear, explain that service in plain language and invite questions at the first follow-up.',
      'Follow-ups with questions addressed', 'follow-ups where families raised questions', 'Count each follow-up once. Do not set a target for discharges.'
    ],
    H_012_04_OBSERVED: [
      'The discharge rate does not show whether families knew who would contact them next.',
      'Care coordination lead',
      'Review the last ten live discharges after at least 180 days. Check whether the family received a contact name and a time for the next call.',
      'If plans lack that information, have the coordinator confirm both details before handoff.',
      'Handoffs with both details confirmed', 'transitions requiring handoff', 'Use the same handoff criteria in both reviews.'
    ],
    H_012_09_OBSERVED: [
      'The weekend share of nursing minutes cannot establish staffing adequacy or response times.',
      'Scheduling lead',
      'Compare the last ten weekend callbacks with the times promised to callers. Separate requests for callbacks from scheduled visits.',
      'If the team regularly misses agreed times during visits, test a designated backup for that interval. Do not target a higher weekend share.',
      'Weekend callbacks made by the agreed time', 'weekend callbacks with an agreed time', 'Check separately for calls with no promised time.'
    ],
    H_012_10_OBSERVED: [
      'This indicator is distinct from the measure covering two of the final three days.',
      'Clinical operations lead',
      'Compare the last ten visit changes near death with the care plan and family preferences. Check whether revised visits had an assigned staff member.',
      'If changes repeatedly went unassigned, ask the receiving shift to confirm who will attend.',
      'Revised visits with an assigned staff member', 'revised visits still wanted', 'Exclude visits declined by the family.'
    ],
    SUMMARY_STAR_RATING: [
      'The overall rating can hide differences across caregiver survey topics.',
      'Patient experience lead',
      'Read ten recent caregiver comments. Choose one recurring question and check ten intake conversations for evidence that staff asked if the answer was clear.',
      'If the same question recurs, try a plain-language explanation and offer families a chance to clarify it.',
      'Conversations with understanding checked', 'conversations covering that topic', 'Review the same topic before and after.'
    ],
    RECOMMEND_TBV: [
      'The recommendation score reflects caregiver experience. It does not identify the cause of a difference.',
      'Patient experience lead',
      'Review ten recent caregiver comments for repeated praise or concerns. If families mention uncertainty about updates, check whether they were given a next step and time.',
      'If families lacked that information, end each update by agreeing who will call next and when. If it already works, share an example with new staff.',
      'Updates with a next step and time agreed', 'updates requiring follow-up', 'Use the same definition of a follow-up in both reviews.'
    ]
  };
  // The first choice reuses the guide shown in the intelligence and executive reports.
  // IDs are stable across releases. Saved tasks retain their original instructions.
  function task(key,title,owner,check,trial,numerator,denominator,definition) {
    return {key,title,owner,check,trial,numerator,denominator,definition};
  }
  const choices = {
    H_012_02_OBSERVED: [
      'Check whether missed visits got a new date',
      task('handoff','Check who took over at shift change','Nursing supervisor',
        'Find the last ten nursing visits still awaiting coverage at shift change. Check the handoff log for a named replacement who accepted each visit.',
        'If visits had no confirmed owner, ask the incoming supervisor to confirm coverage before closing the handoff.',
        'Visits accepted by a replacement','visits awaiting coverage at handoff','Count each visit once at its first handoff.'),
      task('records','Match visit notes to the schedule','Quality coordinator',
        'For the last ten apparent gaps, compare the schedule, signed visit notes and visit log. Separate missing entries from visits that did not happen.',
        'If signed visits are missing from the log, ask the records lead to reconcile the two sources each week.',
        'Signed visits also present in the log','signed visits checked','Use the same cutoff for late entries in both reviews.')
    ],
    H_011_01_OBSERVED: [
      'Compare planned visits with completed visits',
      task('preferences','Check why planned visits changed','Clinical supervisor',
        'Review ten recent stays with a changed visit in the final three days. Check whether the record explains the change, including any family preference.',
        'If reasons are missing, add a reason field to the shift review. Respect decisions to decline visits.',
        'Changed visits with a documented reason','changed visits reviewed','Count each changed visit once.'),
      task('backup','Verify backup coverage for open visits','Scheduling lead',
        'Review the last ten visits in the final three days that needed replacement staff. Check who accepted each visit and when.',
        'If backup coverage was unclear, ask the scheduler to record the replacement and acceptance time.',
        'Visits with confirmed backup coverage','visits needing replacement staff','Exclude visits no longer wanted.')
    ],
    H_008_01_OBSERVED: [
      'Find a recurring omission at admission',
      task('ownership','Check who owns unfinished intake steps','Intake coordinator',
        'Review ten recent intake handoffs. For each unfinished assessment step, look for a named owner and follow-up time.',
        'If either detail is missing, confirm both in the intake handoff.',
        'Open steps with an owner and follow-up time','open steps handed off','Count each step at its first handoff.'),
      task('entry','Compare assessment notes with intake entries','Quality coordinator',
        'Select one applicable assessment step. Compare the original note and the intake entry for ten recent admissions.',
        'If entries disagree, trace one discrepancy with the intake lead before changing the form.',
        'Matching entries','applicable admissions checked','Check the same step, counting missing entries separately from disagreements.')
    ],
    H_012_00_OBSERVED: [
      'Check rescheduling if visit gaps stand out',
      task('components','Identify which index indicators changed','Quality lead',
        'Compare the individual indicators in two available releases. Flag missing data, repeated periods and changes in definitions before comparing values.',
        'If a comparable indicator moved, select one related process for a local review. Avoid inferring a cause from the index.',
        'Indicators with comparable data','indicators reviewed','Use the same indicator list. Skip the follow-up count if no new period is available.'),
      task('followup','Follow up on the last index review','Quality coordinator',
        'Open the previous quality meeting notes. List each indicator the team chose to investigate and check whether the owner reported findings.',
        'If findings are still missing, give each outstanding review an owner and a return date.',
        'Reviews with findings reported','indicator reviews due','Include only reviews due during the period.')
    ],
    H_012_03_OBSERVED: [
      'Check for unanswered questions after intake',
      task('reasons','Check how early departures were recorded','Admissions coordinator',
        'Check the last ten live discharges within seven days of admission. Compare the recorded reason with the transition note and flag missing explanations.',
        'If explanations are unclear, ask the coordinator to confirm the reason at closeout. Respect the decision to leave.',
        'Records with a clear reason','early live discharges reviewed','Measure documentation only.'),
      task('contact','Check who handled questions after discharge','Care coordinator',
        'Review the last ten early live discharges. Look for a contact for any outstanding questions and evidence the family received it.',
        'If the contact was unclear, include it in the closing instructions.',
        'Families given a contact','early transitions needing follow-up','Exclude transitions where follow-up was declined.')
    ],
    H_012_04_OBSERVED: [
      'Confirm families received a handoff plan',
      task('receipt','Verify the next team received the handoff','Transition coordinator',
        'Review the last ten live discharges after at least 180 days. For transfers, look for acknowledgment by the receiving team.',
        'If acknowledgments are missing, assign someone to verify receipt through an approved channel.',
        'Handoffs acknowledged','handoffs requiring acknowledgment','Exclude cases with no receiving team.'),
      task('pending','Check for unresolved transition questions','Care coordinator',
        'Review ten recent late live discharge plans. Check each open question for an assigned person and an agreed response date.',
        'If a question lacked an owner, review unresolved items at the next transition huddle.',
        'Questions with an owner and response date','open transition questions reviewed','Count each question only once.')
    ],
    H_012_09_OBSERVED: [
      'Check whether weekend callbacks were on time',
      task('friday','Check Friday handoffs for weekend visits','Weekend supervisor',
        'Look at the last four Friday schedules. Identify weekend visits still awaiting assignment and check whether the weekend lead accepted each handoff.',
        'If ownership is unclear, confirm open assignments with the weekend lead before the Friday team signs off.',
        'Open visits with an accepted handoff','open visits at Friday handoff','Count each visit once. Do not target more weekend minutes.'),
      task('changes','Check who confirmed weekend schedule changes','Scheduling coordinator',
        'Review the last ten weekend time changes. Check whether the family agreed to the revised time before the visit.',
        'If confirmations are missing, give one scheduler responsibility for confirming the revised time.',
        'Changes confirmed in advance','weekend visits moved to a new time','Exclude cancellations and visits no longer wanted.')
    ],
    H_012_10_OBSERVED: [
      'Check staffing for visits that changed near death',
      task('requests','Trace requests for a visit near death','Clinical coordinator',
        'Check ten recent requests for a visit near death. Look for a documented response to the person who made the request.',
        'If responses were unclear, ask the receiving team to confirm the next step with the caller.',
        'Requests with a documented response','visit requests reviewed','Include declined offers as responses when documented.'),
      task('cancellations','Review cancellations for missing reasons','Care coordinator',
        'Check the last ten cancellations near death. Distinguish changes in wishes or needs from coverage issues and unknown reasons.',
        'If reasons are missing, ask the scheduler to document the reason using the existing internal process.',
        'Cancellations with a recorded reason','cancellations reviewed','Do not treat a declined visit as a failure.')
    ],
    SUMMARY_STAR_RATING: [
      'Check understanding of a recurring question',
      task('contacts','Check after-hours instructions','Patient experience lead',
        'If comments mention difficulty reaching staff, check ten recent welcome calls for an explanation of whom to call after hours.',
        'If instructions are unclear, ask staff to walk through one after-hours example with families.',
        'Calls covering after-hours contact','welcome calls reviewed','Use the same review criteria for each call.'),
      task('concerns','Check whether families got a response','Family services lead',
        'Review the last ten concerns where a family requested a response. Check for a documented update by the agreed date.',
        'If updates were late, assign an owner to check open concerns each morning.',
        'Updates by the agreed date','updates due','Record missing dates separately.')
    ],
    RECOMMEND_TBV: [
      'Check whether families knew the next step',
      task('strengths','Find a practice families praised','Patient experience lead',
        'Review ten recent caregiver comments. Choose one specific practice families praised and check how often it appears in recent team reviews.',
        'If the practice is useful and consistent, share a deidentified example at the next staff meeting.',
        'Reviews showing the practice','applicable team reviews','Use the same practice in both periods.'),
      task('updates','Check whether staff used the preferred contact method','Care coordinator',
        'If caregivers mention missed updates, check ten recent planned updates against the agreed contact method.',
        'If methods differ, ask staff to confirm the preferred method at the next care team handoff.',
        'Updates using the agreed method','updates with a known preference','Check missing preferences separately.')
    ]
  };
  function options(code) {
    if (!Object.hasOwn(choices,code)) return [];
    const [title,...others]=choices[code];
    return [task('base',title,...guides[code].slice(1)),...others];
  }
  function customField(text,min,max) {
    if (typeof text!=='string' || text.trim().length<min || text.length>max ||
        /[\p{Cc}\p{Cf}<>@]|(?:https?:|www\.|\b[\w-]+\.[a-z]{2,}\b)|(?:\d[ .()/-]*){7}|\b(?:DOB|MRN|SSN)\b/iu.test(text))
      throw Error('Use short work instructions only. Remove links, contact information, identifiers and special formatting.');
    return text.trim().replace(/ +/g,' ');
  }
  function select(plan,{taskKey='base',custom}){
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
  Object.defineProperties(guides,{options:{value:options},select:{value:select}});
  Object.defineProperty(guides,'message',{value(plan,due,office) {
    const subject = 'Quality review due ' + due + ' | ' + (plan.taskKey==='custom' ? plan.label : plan.title || plan.label);
    const text = [
      (plan.taskKey==='custom'?'Custom task from your office · ':'') + (plan.title || plan.label),
      'Your team at ' + office + ' assigned you this quality review. Please share a count and one finding with your team lead by ' + due + '.',
      plan.label + ' · CMS certification ' + plan.ccn,
      plan.evidence,
      'Best Hospice calculates these comparisons from public CMS data. Results can cover several offices. They do not establish a cause, a compliance problem or a statistically significant difference.',
      plan.why + ' ' + plan.note,
      '1. Review the assignment\n' + plan.check,
      '2. Discuss what you found\n' + plan.trial + ' If no change is warranted, say so.',
      (plan.taskKey==='components'?'3. Check progress when a new reporting period is available\n':
        '3. If you test a change, check progress\nCompare the 30 days before the test with the next 30 days using the same review criteria. ') +
        plan.numerator + ' out of all ' + plan.denominator + '. ' + plan.definition + ' This is an internal check, not a new CMS score.',
      'Keep all records in your approved internal systems. Do not send patient details by email. This task does not grant dashboard access.',
      'Best Hospice and Home Health'
    ].join('\n\n');
    return {subject,text};
  }});
  if (typeof module === 'object' && module.exports) module.exports = guides;
  else window.qualityGuides = guides;
})();
