import CheckLanguage.Request

/-! What is proved about verdicts (CHK-03, CHK-04).

Two properties need no theorem of their own. `eval` and `judge` are total functions, so they
always end and give the same answer for the same input: Lean accepts no other kind. And `Expr`
carries types, so an expression that would get stuck cannot be built. -/

namespace CheckLanguage

/-! ## A definite verdict does not depend on what was not read -/

/-- `later` still holds whatever `now` knew. -/
def Reading.Kept (now later : Reading α) : Prop := ∀ v, now = .known v → later = .known v

/-- `later` holds every fact `now` holds, and perhaps some that `now` could not read. -/
def Fills (now later : Facts) : Prop := ∀ t name v, now t name = some v → later t name = some v

def Env.Kept (now later : Env Γ) : Prop := ∀ t (v : Var Γ t), (now.get v).Kept (later.get v)

theorem Reading.Kept.rfl {r : Reading α} : r.Kept r := fun _ h => h

theorem Reading.Kept.map {a b : Reading α} (h : a.Kept b) (f : α → β) :
    (a.map f).Kept (b.map f) := by
  intro v hv
  cases a with
  | unread => simp [Reading.map] at hv
  | known x => rw [h x _root_.rfl]; exact hv

theorem Reading.Kept.and {a b a' b' : Reading Bool} (ha : a.Kept a') (hb : b.Kept b') :
    (a.and b).Kept (a'.and b') := by
  intro v hv
  cases a with
  | known x =>
    rw [ha x _root_.rfl]
    cases x with
    | false => exact hv
    | true => exact hb v hv
  | unread why =>
    cases b with
    | unread more => simp [Reading.and] at hv
    | known y =>
      rw [hb y _root_.rfl]
      cases y with
      | true => simp [Reading.and] at hv
      | false =>
        have : v = false := by simpa [Reading.and, eq_comm] using hv
        subst this
        cases a' with
        | unread => simp [Reading.and]
        | known z => cases z <;> simp [Reading.and]

theorem Reading.Kept.or {a b a' b' : Reading Bool} (ha : a.Kept a') (hb : b.Kept b') :
    (a.or b).Kept (a'.or b') := ((ha.map _).and (hb.map _)).map _

theorem Reading.Kept.any {items : List α} {f g : α → Reading Bool}
    (h : ∀ x, (f x).Kept (g x)) :
    (Reading.any (items.map f)).Kept (Reading.any (items.map g)) := by
  induction items with
  | nil => exact .rfl
  | cons x rest ih => exact (h x).or ih

theorem Env.Kept.cons {t : Ty} {now later : Env Γ} (h : now.Kept later) {a b : Reading t.denote}
    (hab : a.Kept b) : (Env.cons a now).Kept (Env.cons b later) := by
  intro u v
  cases v with
  | here => exact hab
  | there v => exact h u v

theorem eval_kept {now later : Facts} (h : Fills now later) (e : Expr Γ t) :
    ∀ {env env' : Env Γ}, env.Kept env' → (eval now e env).Kept (eval later e env') := by
  induction e with
  | fact name =>
    intro env env' _ v hv
    simp only [eval] at hv ⊢
    split at hv
    · next w hw => rw [h _ _ _ hw]; exact hv
    · simp at hv
  | var v => intro _ _ henv; exact henv _ v
  | const | unknown => intro _ _ _; exact .rfl
  | not a ih => intro _ _ henv; exact (ih henv).map _
  | and a b iha ihb => intro _ _ henv; exact (iha henv).and (ihb henv)
  | eq a value ih | lt a value ih | bits a value ih => intro _ _ henv; exact (ih henv).map _
  | any list body ihl ihb =>
    intro env env' henv v hv
    simp only [eval] at hv ⊢
    split at hv
    · next items hi =>
      rw [ihl henv items hi]
      exact Reading.Kept.any (fun _ => ihb (henv.cons .rfl)) v hv
    · simp at hv
  | bind value body ihv ihb => intro _ _ henv; exact ihb (henv.cons (ihv henv))

/-- Whatever the facts that were not read hold, `vulnerable` stays (CHK-04). -/
theorem vulnerable_stays (check : Check) {now later : Facts} (h : Fills now later)
    (hv : judge check now = .vulnerable) : judge check later = .vulnerable := by
  unfold judge at hv ⊢
  split at hv <;> simp_all
  next hk => rw [eval_kept h _ (fun _ v => by cases v) _ hk]

/-- Whatever the facts that were not read hold, `ok` stays: a failure to read never turns into
`ok` (CHK-04). -/
theorem ok_stays (check : Check) {now later : Facts} (h : Fills now later)
    (hv : judge check now = .ok) : judge check later = .ok := by
  unfold judge at hv ⊢
  split at hv <;> simp_all
  next hk => rw [eval_kept h _ (fun _ v => by cases v) _ hk]

/-! ## A verdict depends only on the facts the check names -/

theorem eval_only_named {one other : Facts} (e : Expr Γ t) (env : Env Γ)
    (h : ∀ name ∈ e.facts, ∀ u, one u name = other u name) :
    eval one e env = eval other e env := by
  induction e with
  | fact name => simp only [eval, h name (by simp [Expr.facts])]
  | var | const | unknown => rfl
  | not a ih | eq a _ ih | lt a _ ih | bits a _ ih =>
    simp only [eval, ih env (by simpa [Expr.facts] using h)]
  | and a b iha ihb | bind a b iha ihb =>
    simp only [Expr.facts, List.mem_append] at h
    simp only [eval, iha env fun n hn => h n (.inl hn), fun x => ihb x fun n hn => h n (.inr hn)]
  | any list body ihl ihb =>
    simp only [Expr.facts, List.mem_append] at h
    simp only [eval, ihl env fun n hn => h n (.inl hn), fun x => ihb x fun n hn => h n (.inr hn)]

/-- Snapshots that agree on the facts the check names get the same verdict, whatever else
they hold. -/
theorem only_named_facts_matter (check : Check) {one other : Facts}
    (h : ∀ name ∈ check.condition.facts, ∀ t, one t name = other t name) :
    judge check one = judge check other := by
  unfold judge; rw [eval_only_named _ _ h]

/-! ## Every `unknown` has a reason, and the reason is true -/

/-- What `P` says of every reason, and that there is one. -/
def Reading.Because (P : Cause → Prop) : Reading α → Prop
  | .known _ => True
  | .unread why => why ≠ [] ∧ ∀ c ∈ why, P c

def Env.Because (P : Cause → Prop) (env : Env Γ) : Prop :=
  ∀ t (v : Var Γ t), (env.get v).Because P

theorem Reading.Because.map {a : Reading α} (h : a.Because P) (f : α → β) :
    (a.map f).Because P := by cases a <;> simp_all [Reading.map, Reading.Because]

theorem Reading.Because.and {a b : Reading Bool} (ha : a.Because P) (hb : b.Because P) :
    (a.and b).Because P := by
  cases a with
  | known x => cases x <;> simp_all [Reading.and, Reading.Because]
  | unread why =>
    cases b with
    | known y => cases y <;> simp_all [Reading.and, Reading.Because]
    | unread more =>
      simp only [Reading.and, Reading.Because, List.mem_append] at *
      exact ⟨by simp [ha.1], fun c hc => hc.elim (ha.2 c) (hb.2 c)⟩

theorem Reading.Because.any {items : List α} {f : α → Reading Bool}
    (h : ∀ x, (f x).Because P) : (Reading.any (items.map f)).Because P := by
  induction items with
  | nil => trivial
  | cons x rest ih => exact (((h x).map _).and (ih.map _)).map _

theorem Env.Because.cons {t : Ty} {env : Env Γ} (h : env.Because P) {r : Reading t.denote}
    (hr : r.Because P) : (Env.cons r env).Because P := by
  intro u v
  cases v with
  | here => exact hr
  | there v => exact h u v

theorem eval_because {facts : Facts} {P : Cause → Prop} (hc : P .check) (e : Expr Γ t) :
    ∀ {env : Env Γ}, (∀ name ∈ e.facts, ∀ u, facts u name = none → P (.fact name)) →
      env.Because P → (eval facts e env).Because P := by
  induction e with
  | fact name =>
    intro env hf _
    simp only [eval]
    split
    · trivial
    · next hn => exact ⟨by simp, by simpa using hf name (by simp [Expr.facts]) _ hn⟩
  | var v => intro _ _ henv; exact henv _ v
  | const => intro _ _ _; trivial
  | unknown => intro _ _ _; exact ⟨by simp, by simpa using hc⟩
  | not a ih | eq a _ ih | lt a _ ih | bits a _ ih =>
    intro _ hf henv; exact (ih (by simpa [Expr.facts] using hf) henv).map _
  | and a b iha ihb =>
    intro _ hf henv
    simp only [Expr.facts, List.mem_append] at hf
    exact (iha (fun n hn => hf n (.inl hn)) henv).and (ihb (fun n hn => hf n (.inr hn)) henv)
  | any list body ihl ihb =>
    intro env hf henv
    simp only [Expr.facts, List.mem_append] at hf
    have hl := ihl (fun n hn => hf n (.inl hn)) henv
    simp only [eval]
    split
    · exact Reading.Because.any fun _ =>
        ihb (fun n hn => hf n (.inr hn)) (henv.cons (by trivial))
    · next why hw => rw [hw] at hl; exact hl
  | bind value body ihv ihb =>
    intro _ hf henv
    simp only [Expr.facts, List.mem_append] at hf
    exact ihb (fun n hn => hf n (.inr hn)) (henv.cons (ihv (fun n hn => hf n (.inl hn)) henv))

/-- An `unknown` names at least one reason, and each is the check's own `unknown` or a fact the
check names that was not read. -/
theorem unknown_has_true_reasons (check : Check) (facts : Facts) (why : List Cause)
    (h : judge check facts = .unknown why) :
    why ≠ [] ∧ ∀ c ∈ why, c = .check ∨
      ∃ name ∈ check.condition.facts, c = .fact name ∧ ∃ t, facts t name = none := by
  have because := eval_because (facts := facts)
    (P := fun c => c = .check ∨
      ∃ name ∈ check.condition.facts, c = .fact name ∧ ∃ t, facts t name = none)
    (.inl rfl) check.condition (env := .nil)
    (fun name hn t ht => .inr ⟨name, hn, rfl, t, ht⟩) (fun _ v => by cases v)
  unfold judge at h
  split at h <;> simp_all [Reading.Because]

/-! ## The work is bounded by the size of the check and the length of the lists -/

/-- No list is longer than `n`. -/
def Facts.Within (facts : Facts) (n : Nat) : Prop :=
  ∀ s name (items : List s.denote), facts (.many s) name = some items → items.length ≤ n

def Reading.Within (n : Nat) : {t : Ty} → Reading t.denote → Prop
  | .one _, _ => True
  | .many _, .known items => items.length ≤ n
  | .many _, .unread _ => True

def Env.Within (env : Env Γ) (n : Nat) : Prop := ∀ t (v : Var Γ t), (env.get v).Within n

theorem Env.Within.cons {t : Ty} {env : Env Γ} (h : env.Within n) {r : Reading t.denote}
    (hr : r.Within n) : (Env.cons r env).Within n := by
  intro u v
  cases v with
  | here => exact hr
  | there v => exact h u v

theorem eval_within {facts : Facts} (hf : facts.Within n) (e : Expr Γ t) :
    ∀ {env : Env Γ}, env.Within n → (eval facts e env).Within n := by
  induction e with
  | @fact Γ t name =>
    intro _ _
    cases t with
    | one => trivial
    | many s =>
      simp only [eval]
      split
      · next v hv => exact hf s name v hv
      · trivial
  | var v => intro _ henv; exact henv _ v
  | const | unknown | not | and | eq | lt | bits | any => intro _ _; trivial
  | bind value body ihv ihb => intro _ henv; exact ihb (henv.cons (ihv henv))

theorem sum_le {items : List α} {f : α → Nat} {k : Nat} (h : ∀ x, f x ≤ k) :
    (items.map f).sum ≤ items.length * k := by
  induction items with
  | nil => simp
  | cons x rest ih =>
    simp only [List.map_cons, List.sum_cons, List.length_cons, Nat.succ_mul]
    have := h x
    omega

theorem steps_bounded {facts : Facts} (hf : facts.Within n) (e : Expr Γ t) :
    ∀ {env : Env Γ}, env.Within n → steps facts e env ≤ e.size * (n + 1) ^ e.walks := by
  have grow {a b : Nat} (h : a ≤ b) : (n + 1) ^ a ≤ (n + 1) ^ b :=
    Nat.pow_le_pow_right (Nat.succ_pos n) h
  have two (a b wa wb : Nat) : a * (n + 1) ^ wa + b * (n + 1) ^ wb + 1
      ≤ (a + b + 1) * (n + 1) ^ max wa wb := by
    have ha := Nat.mul_le_mul_left a (grow (Nat.le_max_left wa wb))
    have hb := Nat.mul_le_mul_left b (grow (Nat.le_max_right wa wb))
    have h1 : 1 ≤ (n + 1) ^ max wa wb := Nat.one_le_pow _ _ (Nat.succ_pos n)
    simp only [Nat.add_mul, Nat.one_mul]
    omega
  induction e with
  | fact | var | const | unknown => intro _ _; simp [steps, Expr.size, Expr.walks]
  | not a ih | eq a _ ih | lt a _ ih | bits a _ ih =>
    intro env henv
    have := ih henv
    have h1 : 1 ≤ (n + 1) ^ a.walks := Nat.one_le_pow _ _ (Nat.succ_pos n)
    simp only [steps, Expr.size, Expr.walks, Nat.add_mul, Nat.one_mul]
    omega
  | and a b iha ihb =>
    intro env henv
    have := iha henv
    have := ihb henv
    have := two a.size b.size a.walks b.walks
    simp only [steps, Expr.size, Expr.walks]
    omega
  | bind a b iha ihb =>
    intro env henv
    have := iha henv
    have := ihb (henv.cons (eval_within hf a henv))
    have := two a.size b.size a.walks b.walks
    simp only [steps, Expr.size, Expr.walks]
    omega
  | any list body ihl ihb =>
    intro env henv
    have hl := ihl henv
    have hw := eval_within hf list henv
    have key := two list.size body.size list.walks (body.walks + 1)
    simp only [steps, Expr.size, Expr.walks]
    split
    · next items hi =>
      rw [hi] at hw
      have hs : (items.map fun item => steps facts body (.cons (.known item) env)).sum
          ≤ items.length * (body.size * (n + 1) ^ body.walks) :=
        sum_le fun _ => ihb (henv.cons (by trivial))
      have hlen := Nat.mul_le_mul_right (body.size * (n + 1) ^ body.walks)
        (Nat.le_succ_of_le hw : items.length ≤ n + 1)
      have same : (n + 1) * (body.size * (n + 1) ^ body.walks)
          = body.size * (n + 1) ^ (body.walks + 1) := by
        rw [Nat.pow_succ, Nat.mul_left_comm, Nat.mul_comm (n + 1)]
      exact Nat.le_trans (Nat.succ_le_succ
        (Nat.add_le_add hl (Nat.le_trans hs (Nat.le_trans hlen (Nat.le_of_eq same))))) key
    · omega

/-- A verdict takes at most the size of the check times one more than the longest list. -/
theorem verdict_is_bounded (check : Check) {facts : Facts} (hf : facts.Within n) :
    steps facts check.condition .nil ≤ maxSize * (n + 1) := by
  refine Nat.le_trans (steps_bounded hf _ (fun _ v => by cases v)) ?_
  refine Nat.mul_le_mul check.small ?_
  calc (n + 1) ^ check.condition.walks
      ≤ (n + 1) ^ 1 := Nat.pow_le_pow_right (Nat.succ_pos n) check.flat
    _ = n + 1 := Nat.pow_one _

theorem mapM_length {f : α → Option β} : ∀ {items : List α} {read : List β},
    items.mapM f = some read → read.length = items.length := by
  intro items
  induction items with
  | nil => intro read h; simp_all
  | cons x rest ih =>
    intro read h
    simp only [List.mapM_cons, Option.bind_eq_bind, Option.pure_def, Option.bind_eq_some_iff] at h
    obtain ⟨_, _, _, hr, same⟩ := h
    cases same
    simp [ih hr]

/-- What a request sends never holds a longer list than `maxItems`. -/
theorem request_within (values : Lean.Json) : (factsOf values).Within maxItems := by
  intro s name items h
  simp only [factsOf, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
  obtain ⟨value, _, h⟩ := h
  cases value <;> simp [Ty.read] at h
  obtain ⟨small, h⟩ := h
  simpa [mapM_length h] using small

/-- So every verdict ends within a number of steps known beforehand. -/
theorem request_is_bounded (check : Check) (values : Lean.Json) :
    steps (factsOf values) check.condition .nil ≤ maxSize * (maxItems + 1) :=
  verdict_is_bounded check (request_within values)

end CheckLanguage
