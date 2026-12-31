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
      'A gap in recorded nursing visits does not establish a staffing problem.',
      'Nursing operations lead',
      'Review the last ten gaps against visit plans. Separate choices by patients, recording delays and visits that needed a new date.',
      'If rescheduling stalled, give one person responsibility for confirming the new date with each family.',
      'Visits with a confirmed new date', 'visits requiring a new date', 'Exclude visits no longer wanted or needed.'
    ],
    H_012_03_OBSERVED: [
      'An early live discharge alone does not establish whether admission was appropriate.',
      'Admissions lead',
      'Group recent early live discharges by documented reason. Check for repeated questions about the services offered.',
      'If expectations were unclear, explain that service in plain language and invite questions at the first follow-up.',
      'Follow-ups with questions addressed', 'follow-ups where families raised questions', 'Count each follow-up once. Do not set a target for discharges.'
    ],
    H_012_04_OBSERVED: [
      'The discharge rate does not show whether families knew who would contact them next.',
      'Care coordination lead',
      'Check ten recent transitions for a named next contact and a time communicated to the family.',
      'If plans lack that information, have the coordinator confirm both details before handoff.',
      'Handoffs with both details confirmed', 'transitions requiring handoff', 'Use the same handoff criteria in both reviews.'
    ],
    H_012_09_OBSERVED: [
      'The weekend share of nursing minutes cannot establish staffing adequacy or response times.',
      'Scheduling lead',
      'Compare weekend call logs with the times promised to callers. Separate requests for callbacks from scheduled visits.',
      'If the team regularly misses agreed times during visits, test a designated backup for that interval. Do not target a higher weekend share.',
      'Weekend callbacks made by the agreed time', 'weekend callbacks with an agreed time', 'Check separately for calls with no promised time.'
    ],
    H_012_10_OBSERVED: [
      'This indicator is distinct from the measure covering two of the final three days.',
      'Clinical operations lead',
      'Compare recent visit changes near death with the care plan and family preferences. Check whether revised visits had an assigned staff member.',
      'If changes repeatedly went unassigned, ask the receiving shift to confirm who will attend.',
      'Revised visits with an assigned staff member', 'revised visits still wanted', 'Exclude visits declined by the family.'
    ],
    SUMMARY_STAR_RATING: [
      'The overall rating can hide differences across caregiver survey topics.',
      'Patient experience lead',
      'Choose one recurring question in caregiver feedback. Check whether staff clarified it during the first conversation.',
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
  Object.defineProperty(guides,'message',{value(plan,due,office) {
    const subject = 'Quality review due ' + due + ' | ' + plan.label;
    const text = [
      'Your team at ' + office + ' assigned you this quality review. Please share a count and one finding with your team lead by ' + due + '.',
      plan.label + ' · CMS certification ' + plan.ccn,
      plan.evidence,
      'Best Hospice calculates these comparisons from public CMS data. Results can cover several offices. They do not establish a cause, a compliance problem or a statistically significant difference.',
      plan.why + ' ' + plan.note,
      '1. Check the records\n' + plan.check,
      '2. Decide whether to act\n' + plan.trial + ' If no change is warranted, say so.',
      '3. If you test a change, check progress\nCompare the 30 days before the test with the next 30 days using the same review criteria. ' +
        plan.numerator + ' out of all ' + plan.denominator + '. ' + plan.definition + ' This is an internal check, not a new CMS score.',
      'Keep all records in your approved internal systems. Do not send patient details by email. This task does not grant dashboard access.',
      'Best Hospice and Home Health'
    ].join('\n\n');
    return {subject,text};
  }});
  if (typeof module === 'object' && module.exports) module.exports = guides;
  else window.qualityGuides = guides;
})();
