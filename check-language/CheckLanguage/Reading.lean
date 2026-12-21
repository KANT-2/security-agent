/-! Values that may not be known, and the logic of conditions over them (CHK-04). -/

namespace CheckLanguage

/-- Why a value is not known: a fact that was not read, or the check's own `unknown`. -/
inductive Cause where
  | fact (name : String)
  | check
  deriving DecidableEq, Repr

/-- A value, or the reasons it is not known. -/
inductive Reading (α : Type) where
  | known (value : α)
  | unread (why : List Cause)

namespace Reading

def map (f : α → β) : Reading α → Reading β
  | known a => known (f a)
  | unread why => unread why

def not : Reading Bool → Reading Bool := map (!·)

/-- False when either side is false, whatever the other is. True when both are. -/
def and : Reading Bool → Reading Bool → Reading Bool
  | known false, _ => known false
  | known true, b => b
  | unread _, known false => known false
  | unread why, known true => unread why
  | unread why, unread more => unread (why ++ more)

/-- True when either side is true, whatever the other is. False when both are. -/
def or (a b : Reading Bool) : Reading Bool := (a.not.and b.not).not

/-- True when one is true. False when all are false, so also when there are none. -/
def any : List (Reading Bool) → Reading Bool
  | [] => known false
  | r :: rest => r.or (any rest)

end Reading
end CheckLanguage
