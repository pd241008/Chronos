/- Chronos Formal Verification Layer (Lean 4)

   Models copy-on-write pre-image extent shadowing over an abstract block
   disk and volatile page cache (`ByteStore := InodeId -> Offset -> UInt8`),
   paired with the control-plane lifecycle state machine (`FSState`).

   Mechanizes:
     1. Byte-level shadow cancellation (`applyShadow_cancels_update`):
        Capturing the pre-image `store` before `updateExtent` and splicing
        it back cancels arbitrary extent writes byte-for-byte.
     2. Unflushed suffix invariance & trace preservation
        (`storage_step_preserves_inv`): Arbitrary interleavings of shadowed
        VFS writes (`write_shadow`) and kernel writeback flushes
        (`flush_writeback`) preserve bit-exact recoverability.
     3. End-to-end micro-rollback (`rollback_restores_clean_bytes`):
        `applyRollback` restores both durable `disk` and `cache` equal to
        `cleanDisk` byte-for-byte.
     4. Power-loss crash safety (`crash_drop_preserves_recoverability`):
        Dropping volatile page cache preserves disk recoverability to
        `cleanDisk` byte-for-byte via `recoverFromDisk`.
     5. Control-plane protocol lifecycle invariants
        (`crash_consistent_rollback`, `no_orphan_inode_leakage`,
        `no_journal_desync`).
-/

abbrev InodeId := Nat
abbrev Offset := Nat
abbrev Byte := UInt8
abbrev Size := Nat
abbrev Timestamp := Nat
abbrev Pid := Nat

/-- Byte-addressable storage mapping `(inode, byte_offset) -> byte`. -/
abbrev ByteStore := InodeId → Offset → Byte

/-- Write `[off, off + len)` bytes into `store` at `ino`. -/
def updateExtent (store : ByteStore) (ino : InodeId) (off len : Nat)
    (payload : Offset → Byte) : ByteStore :=
  fun i o =>
    if i = ino ∧ off ≤ o ∧ o < off + len then payload (o - off) else store i o

/-- Ring-buffer shadow pre-image record covering `[off, off + len)`. -/
structure ShadowRecord where
  pid      : Pid
  ino      : InodeId
  off      : Offset
  len      : Nat
  preimage : Offset → Byte
  ts       : Timestamp

/-- True iff `r` covers coordinate `(i, o)`. -/
def covers (r : ShadowRecord) (i : InodeId) (o : Offset) : Prop :=
  i = r.ino ∧ r.off ≤ o ∧ o < r.off + r.len

/-- Restore a single shadow record onto a target `ByteStore`. -/
def applyShadow (r : ShadowRecord) (store : ByteStore) : ByteStore :=
  fun i o =>
    if i = r.ino ∧ r.off ≤ o ∧ o < r.off + r.len then r.preimage (o - r.off) else store i o

/-- Replay shadow log from newest (head) back to oldest (tail). -/
def replayShadows (log : List ShadowRecord) (store : ByteStore) : ByteStore :=
  log.foldl (fun acc r => applyShadow r acc) store

theorem replayShadows_append (u f : List ShadowRecord) (store : ByteStore) :
    replayShadows (u ++ f) store = replayShadows f (replayShadows u store) := by
  dsimp [replayShadows]
  exact List.foldl_append

/-- Abstract Linux storage stack: durable disk, page cache, dirty mask, and CoW shadow log. -/
structure StorageState where
  disk         : ByteStore
  cache        : ByteStore
  dirtyMask    : InodeId → Offset → Bool
  shadowLog    : List ShadowRecord
  journalValid : Bool
  inodesSynced : Bool

/-- Initial clean state where volatile page cache matches durable disk. -/
def mkCleanStorage (cleanDisk : ByteStore) : StorageState :=
  { disk := cleanDisk
    cache := cleanDisk
    dirtyMask := fun _ _ => false
    shadowLog := []
    journalValid := true
    inodesSynced := true }

/-- Helper applying a synchronous shadowed VFS write before modifying `cache`. -/
def stepWriteShadow (st : StorageState) (pid : Pid) (ino : InodeId) (off len : Nat)
    (payload : Offset → Byte) (ts : Timestamp) : StorageState :=
  let srec : ShadowRecord :=
    { pid := pid, ino := ino, off := off, len := len
      preimage := fun k => st.cache ino (off + k), ts := ts }
  { st with
      cache := updateExtent st.cache ino off len payload
      dirtyMask := fun i o =>
        if i = ino ∧ off ≤ o ∧ o < off + len then true else st.dirtyMask i o
      shadowLog := srec :: st.shadowLog }

/-- Step relation over storage execution with pre-image capture and writeback. -/
inductive StorageStep : StorageState → StorageState → Prop
  | write_shadow (st : StorageState) (pid : Pid) (ino : InodeId) (off len : Nat)
      (payload : Offset → Byte) (ts : Timestamp) :
      StorageStep st (stepWriteShadow st pid ino off len payload ts)
  | flush_writeback (st : StorageState) :
      StorageStep st { st with disk := st.cache, dirtyMask := fun _ _ => false }

/-- Multi-step execution trace starting from `s0`. -/
inductive StorageReach : StorageState → StorageState → Prop
  | refl (s : StorageState) : StorageReach s s
  | step {s1 s2 s3 : StorageState} :
      StorageStep s1 s2 → StorageReach s2 s3 → StorageReach s1 s3

/-- Crash transition: power failure drops volatile page cache, reverting RAM to durable disk. -/
def crashDropCache (st : StorageState) : StorageState :=
  { st with
      cache := st.disk
      dirtyMask := fun _ _ => false }

/-- Surgical micro-rollback: replay inverse pre-images over both cache and durable disk. -/
def applyRollback (st : StorageState) : StorageState :=
  let restored := replayShadows st.shadowLog st.cache
  { disk := restored
    cache := restored
    dirtyMask := fun _ _ => false
    shadowLog := []
    journalValid := st.journalValid
    inodesSynced := st.inodesSynced }

/-- Crash-time recovery from pinned ring-buffer log over the surviving post-crash disk. -/
def recoverFromDisk (st : StorageState) : StorageState :=
  let restored := replayShadows st.shadowLog st.disk
  { disk := restored
    cache := restored
    dirtyMask := fun _ _ => false
    shadowLog := []
    journalValid := st.journalValid
    inodesSynced := st.inodesSynced }

/-- True iff some record in `log` touches `(i, o)`. -/
def logTouches : List ShadowRecord → InodeId → Offset → Prop
  | [], _, _ => False
  | r :: rs, i, o => covers r i o ∨ logTouches rs i o

/-- An unflushed prefix `u` accurately shadows `cache` relative to `disk` when:
    (1) replaying `u` onto `cache` recovers `disk`,
    (2) replaying `u` onto `disk` preserves `disk`, and
    (3) any untouched coordinate has identical `cache` and `disk`. -/
def validUnflushed (u : List ShadowRecord) (cache disk : ByteStore) : Prop :=
  replayShadows u cache = disk ∧
  replayShadows u disk = disk ∧
  (∀ i o, ¬ logTouches u i o → cache i o = disk i o)

/-- Semantic invariant connecting every reachable storage state back to `cleanDisk`. -/
def storageRollbackInv (cleanDisk : ByteStore) (st : StorageState) : Prop :=
  (∃ u f : List ShadowRecord,
    st.shadowLog = u ++ f ∧
    validUnflushed u st.cache st.disk ∧
    replayShadows f st.disk = cleanDisk) ∧
  st.journalValid = true ∧
  st.inodesSynced = true

/-- Lemma 1: Applying a pre-image shadow record cancels an extent update byte-for-byte. -/
theorem applyShadow_cancels_update (store : ByteStore) (ino : InodeId) (off len : Nat)
    (payload : Offset → Byte) (pid : Pid) (ts : Timestamp) :
    applyShadow
      { pid := pid, ino := ino, off := off, len := len
        preimage := fun k => store ino (off + k), ts := ts }
      (updateExtent store ino off len payload) = store := by
  funext i o
  dsimp [applyShadow, updateExtent]
  by_cases h : i = ino ∧ off ≤ o ∧ o < off + len
  · rcases h with ⟨rfl, hlo, hhi⟩
    simp [hlo, hhi, Nat.add_sub_of_le hlo]
  · simp [h]

/-- Key locality property of `replayShadows`: if `s1` and `s2` agree on all `(i, o)`
    not covered by `u`, they can differ only outside; specifically, prepending `srec`
    which reads `cache` keeps `replayShadows (srec :: u) disk = disk`. -/
theorem replayShadows_agrees_outside (u : List ShadowRecord) (s1 s2 : ByteStore) :
    (∀ i o, ¬ logTouches u i o → s1 i o = s2 i o) →
    replayShadows u s1 = replayShadows u s2 := by
  induction u generalizing s1 s2 with
  | nil =>
    intro hag
    funext i o
    exact hag i o (by simp [logTouches])
  | cons r rs ih =>
    intro hag
    dsimp [replayShadows, List.foldl]
    apply ih
    intro i o hnot
    dsimp [applyShadow]
    by_cases hc : i = r.ino ∧ r.off ≤ o ∧ o < r.off + r.len
    · simp [hc]
    · simp [hc]
      exact hag i o (fun ht => hnot (by cases ht with | inl h1 => exact absurd h1 hc | inr h2 => exact h2))

/-- Theorem 1 (Storage Trace Invariant Preservation):
    Every `StorageStep` (`write_shadow` or `flush_writeback`) preserves `storageRollbackInv`. -/
theorem storage_step_preserves_inv (cleanDisk : ByteStore) (s1 s2 : StorageState) :
    StorageStep s1 s2 → storageRollbackInv cleanDisk s1 → storageRollbackInv cleanDisk s2 := by
  intro hstep hinv
  rcases hinv with ⟨⟨u, f, hlog, ⟨huc, hud, hnout⟩, hf⟩, hj, hi⟩
  cases hstep with
  | write_shadow pid ino off len payload ts =>
    dsimp [storageRollbackInv, stepWriteShadow]
    let srec : ShadowRecord :=
      { pid := pid, ino := ino, off := off, len := len
        preimage := fun k => s1.cache ino (off + k), ts := ts }
    refine ⟨⟨srec :: u, f, ?_, ?_, hf⟩, hj, hi⟩
    · rw [hlog]; rfl
    · refine ⟨?_, ?_, ?_⟩
      · dsimp [replayShadows, List.foldl]
        rw [applyShadow_cancels_update]
        exact huc
      · dsimp [replayShadows, List.foldl]
        have h_eq :
            ∀ i o, ¬ logTouches u i o → (applyShadow srec s1.disk) i o = s1.disk i o := by
          intro i o hnt
          dsimp [applyShadow, srec]
          by_cases hc : i = ino ∧ off ≤ o ∧ o < off + len
          · rcases hc with ⟨rfl, hlo, hhi⟩
            simp [hlo, hhi, Nat.add_sub_of_le hlo]
            exact hnout i o hnt
          · simp [hc]
        change replayShadows u (applyShadow srec s1.disk) = s1.disk
        rw [replayShadows_agrees_outside u _ s1.disk h_eq]
        exact hud
      · intro i o hnot
        have hnot_hd : ¬ covers srec i o := fun hc => hnot (Or.inl hc)
        have hnot_tl : ¬ logTouches u i o := fun ht => hnot (Or.inr ht)
        dsimp [updateExtent, covers, srec] at hnot_hd ⊢
        simp [hnot_hd]
        exact hnout i o hnot_tl
  | flush_writeback =>
    dsimp [storageRollbackInv]
    refine ⟨⟨[], s1.shadowLog, rfl, ?_, ?_⟩, hj, hi⟩
    · refine ⟨rfl, rfl, fun _ _ _ => rfl⟩
    · rw [hlog, replayShadows_append, huc, hf]

/-- Inductive lift of `storage_step_preserves_inv` across multi-step traces. -/
theorem storage_reach_preserves_inv (cleanDisk : ByteStore) (s1 s2 : StorageState) :
    StorageReach s1 s2 → storageRollbackInv cleanDisk s1 → storageRollbackInv cleanDisk s2 := by
  intro hreach
  induction hreach with
  | refl => intro h; exact h
  | step hstep _ ih =>
    intro hinv
    exact ih (storage_step_preserves_inv cleanDisk _ _ hstep hinv)

/-- Lemma 2: The initial clean state trivially satisfies `storageRollbackInv`. -/
theorem clean_storage_satisfies_inv (cleanDisk : ByteStore) :
    storageRollbackInv cleanDisk (mkCleanStorage cleanDisk) := by
  refine ⟨⟨[], [], rfl, ⟨rfl, rfl, fun _ _ _ => rfl⟩, rfl⟩, rfl, rfl⟩

/-- Theorem 2 (Byte-Exact Micro-Rollback):
    For any reachable state modified by arbitrary shadowed writes and flushes,
    `applyRollback` restores `disk` and `cache` equal to `cleanDisk` byte-for-byte. -/
theorem rollback_restores_clean_bytes (cleanDisk : ByteStore) (st : StorageState) :
    StorageReach (mkCleanStorage cleanDisk) st →
    ∀ (ino : InodeId) (off : Offset),
      (applyRollback st).disk ino off = cleanDisk ino off ∧
      (applyRollback st).cache ino off = cleanDisk ino off := by
  intro hreach ino off
  have hinv := storage_reach_preserves_inv cleanDisk _ st hreach (clean_storage_satisfies_inv cleanDisk)
  rcases hinv with ⟨⟨u, f, hlog, ⟨huc, _, _⟩, hf⟩, _, _⟩
  have hfull : replayShadows st.shadowLog st.cache = cleanDisk := by
    rw [hlog, replayShadows_append, huc, hf]
  dsimp [applyRollback]
  rw [hfull]
  exact ⟨rfl, rfl⟩

/-- Theorem 3 (Power-Loss Crash Resilience):
    Dropping volatile page cache (`crashDropCache`) leaves the surviving disk
    byte-exact recoverable to `cleanDisk` via `recoverFromDisk`. -/
theorem crash_drop_preserves_recoverability (cleanDisk : ByteStore) (st : StorageState) :
    StorageReach (mkCleanStorage cleanDisk) st →
    ∀ (ino : InodeId) (off : Offset),
      (recoverFromDisk (crashDropCache st)).disk ino off = cleanDisk ino off := by
  intro hreach ino off
  have hinv := storage_reach_preserves_inv cleanDisk _ st hreach (clean_storage_satisfies_inv cleanDisk)
  rcases hinv with ⟨⟨u, f, hlog, ⟨_, hud, _⟩, hf⟩, _, _⟩
  have hdisk_full : replayShadows st.shadowLog st.disk = cleanDisk := by
    rw [hlog, replayShadows_append, hud, hf]
  dsimp [recoverFromDisk, crashDropCache]
  rw [hdisk_full]

/- ==========================================================================
   Control-Plane Protocol Lifecycle Model
   ========================================================================== -/

structure ProcTree where
  root     : Pid
  children : Pid → List Pid

structure ShadowContext where
  activeInos     : List InodeId
  pendingShadows : List ShadowRecord
  journalValid   : Bool
  inodesSynced   : Bool

inductive FSState : Type
  | clean   : FSState
  | dirty   : ShadowContext → FSState
  | rolling : ShadowContext → FSState

inductive step : FSState → FSState → Prop
  | write_step (ctx : ShadowContext)
      (h_j : ctx.journalValid = true) (h_i : ctx.inodesSynced = true) :
      step FSState.clean (FSState.dirty ctx)
  | shadow_step (ctx : ShadowContext) :
      step (FSState.dirty ctx) (FSState.rolling ctx)
  | restore_step (ctx : ShadowContext) :
      step (FSState.rolling ctx) FSState.clean

def orphan_inode_leakage : FSState → Prop
  | FSState.clean => False
  | FSState.dirty ctx => ctx.inodesSynced = false
  | FSState.rolling ctx => ctx.inodesSynced = false

def journal_desync : FSState → Prop
  | FSState.clean => False
  | FSState.dirty ctx => ctx.journalValid = false
  | FSState.rolling ctx => ctx.journalValid = false

def restore_bit_exact : FSState → Prop
  | FSState.clean => True
  | FSState.dirty _ => False
  | FSState.rolling ctx => ctx.journalValid = true ∧ ctx.inodesSynced = true

def rollback_invariant (s : FSState) : Prop :=
  match s with
  | FSState.clean => True
  | FSState.dirty ctx => ¬ orphan_inode_leakage (FSState.dirty ctx) ∧ ¬ journal_desync (FSState.dirty ctx)
  | FSState.rolling ctx => restore_bit_exact (FSState.rolling ctx)

/-- Theorem 4 (Protocol Lifecycle Preservation): Transition safety across `FSState`. -/
theorem crash_consistent_rollback :
    ∀ (s s' : FSState), step s s' → rollback_invariant s → rollback_invariant s' := by
  intro s s' h_step h_inv
  cases h_step with
  | write_step ctx hj hi =>
    dsimp [rollback_invariant, orphan_inode_leakage, journal_desync]
    exact ⟨by simp [hi], by simp [hj]⟩
  | shadow_step ctx =>
    dsimp [rollback_invariant, orphan_inode_leakage, journal_desync] at h_inv
    dsimp [rollback_invariant, restore_bit_exact]
    rcases h_inv with ⟨h_no_leak, h_no_desync⟩
    have h_i : ctx.inodesSynced = true := by
      cases hc : ctx.inodesSynced
      · exfalso; apply h_no_leak; simp [hc]
      · rfl
    have h_j : ctx.journalValid = true := by
      cases hj : ctx.journalValid
      · exfalso; apply h_no_desync; simp [hj]
      · rfl
    exact ⟨h_j, h_i⟩
  | restore_step ctx =>
    dsimp [rollback_invariant]

theorem no_orphan_inode_leakage :
    ∀ (s : FSState), rollback_invariant s → ¬ orphan_inode_leakage s := by
  intro s h_inv
  cases s with
  | clean => simp [orphan_inode_leakage]
  | dirty ctx => exact h_inv.1
  | rolling ctx =>
    intro h_leak
    have hi : ctx.inodesSynced = true := h_inv.2
    have h_not : ctx.inodesSynced = false := h_leak
    rw [hi] at h_not
    contradiction

theorem no_journal_desync :
    ∀ (s : FSState), rollback_invariant s → ¬ journal_desync s := by
  intro s h_inv
  cases s with
  | clean => simp [journal_desync]
  | dirty ctx => exact h_inv.2
  | rolling ctx =>
    intro h_desync
    have hj : ctx.journalValid = true := h_inv.1
    have h_not : ctx.journalValid = false := h_desync
    rw [hj] at h_not
    contradiction
