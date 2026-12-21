/-! Why a check was refused, and where. -/

namespace CheckLanguage

/-- A place in a check: line and column, both from 1. -/
structure Place where
  line : Nat := 1
  column : Nat := 1
  deriving Repr

/-- `code` names what is wrong, for the app to say in words. `about` is the part of the check it
is about, as written there: never a value from a server (SEC-04). -/
structure Refusal where
  code : String
  place : Place := {}
  about : String := ""
  deriving Repr

end CheckLanguage
