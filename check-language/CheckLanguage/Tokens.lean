import CheckLanguage.Refusal

/-! Splits a check into tokens. -/

namespace CheckLanguage

inductive Token where
  | word (name : String)
  | number (value : Nat)
  | text (value : String)
  | sign (symbol : String)
  | finish
  deriving DecidableEq, Repr

def Token.shown : Token → String
  | .word name => name
  | .number value => toString value
  | .text value => s!"\"{value}\""
  | .sign symbol => symbol
  | .finish => "the end"

structure Placed where
  token : Token
  place : Place

/-- The most digits a number may have. -/
def maxDigits : Nat := 18

/-- Characters nobody sees: control characters, and those that hide, join or reorder text. A
person approves a check by reading it, so it must not hold any (SRV-04). -/
private def unseen : List (Nat × Nat) :=
  [(0x0, 0x8), (0xB, 0x1F), (0x7F, 0x9F), (0xAD, 0xAD), (0x34F, 0x34F), (0x61C, 0x61C),
   (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F), (0x200B, 0x200F), (0x2028, 0x202E),
   (0x2060, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0),
   (0xFFF0, 0xFFFB), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF)]

def isUnseen (c : Char) : Bool :=
  unseen.any fun (first, last) => first ≤ c.toNat && c.toNat ≤ last

/-- Where the first character nobody sees is. -/
private def findUnseen : List Char → Place → Option Place
  | [], _ => none
  | c :: rest, place =>
    if isUnseen c then some place
    else if c == '\n' then findUnseen rest ⟨place.line + 1, 1⟩
    else findUnseen rest { place with column := place.column + 1 }

private def isLetter (c : Char) : Bool := c.isAlpha || c == '_'
private def isPart (c : Char) : Bool := c.isAlphanum || c == '_'

private def pairs : List String := ["=>", "==", "!=", "<=", ">=", "&&", "||"]
private def singles : List Char := ['!', '<', '>', '(', ')', '[', ']', '.', ',', ';', '=', '-']

private def digits (base : Nat) (cs : List Char) : Nat :=
  cs.foldl (fun n c => n * base + (c.toNat - '0'.toNat)) 0

/-- Reads tokens off the characters. `fuel` is at least their number, and each step takes one. -/
private def scan : (fuel : Nat) → List Char → Place → Except Refusal (List Placed)
  | 0, _, place | _, [], place => .ok [⟨.finish, place⟩]
  | fuel + 1, c :: rest, place => do
    let after (n : Nat) : Place := { place with column := place.column + n }
    let one (token : Token) (length : Nat) (left : List Char) := do
      return ⟨token, place⟩ :: (← scan fuel left (after length))
    if c == '\n' then
      scan fuel rest ⟨place.line + 1, 1⟩
    else if c == ' ' || c == '\t' then
      scan fuel rest (after 1)
    else if c == '/' && rest.head? == some '/' then
      -- The end of the line stays, so the next line gets its number.
      scan fuel (rest.dropWhile (· != '\n')) place
    else if c == '"' then
      let body := rest.takeWhile fun c => c != '"' && c != '\n'
      let left := rest.drop body.length
      if left.head? == some '"' then
        one (.text (String.ofList body)) (body.length + 2) left.tail
      else
        throw { code := "text_open", place }
    else if c.isDigit then
      let written := (c :: rest).takeWhile isPart
      let left := (c :: rest).drop written.length
      let (base, figures) := match written with
        | '0' :: 'o' :: octal => (8, octal)
        | decimal => (10, decimal)
      let fits (d : Char) := d.isDigit && d.toNat - '0'.toNat < base
      if figures.isEmpty || !figures.all fits || figures.length > maxDigits then
        throw { code := "number", place, about := String.ofList written }
      one (.number (digits base figures)) written.length left
    else if isLetter c then
      let written := (c :: rest).takeWhile isPart
      one (.word (String.ofList written)) written.length ((c :: rest).drop written.length)
    else
      let two := String.ofList (c :: rest.take 1)
      if pairs.contains two then one (.sign two) 2 rest.tail
      else if singles.contains c then one (.sign c.toString) 1 rest
      else throw { code := "character", place, about := c.toString }

def tokens (source : String) : Except Refusal (List Placed) := do
  let characters := source.toList
  if let some place := findUnseen characters {} then throw { code := "unseen", place }
  scan (characters.length + 1) characters {}

end CheckLanguage
