import CheckLanguage.Proofs

/-! The axioms each result rests on. The build fails if one changes: `sorryAx` would mean a
missing proof, and `Lean.ofReduceBool` trusting the compiler. -/

namespace CheckLanguage

/-- info: 'CheckLanguage.vulnerable_stays' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms vulnerable_stays

/-- info: 'CheckLanguage.ok_stays' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms ok_stays

/-- info: 'CheckLanguage.only_named_facts_matter' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms only_named_facts_matter

/-- info: 'CheckLanguage.unknown_has_true_reasons' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms unknown_has_true_reasons

/-- info: 'CheckLanguage.request_is_bounded' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms request_is_bounded

end CheckLanguage
