//! Executable reference model for schema v1 admission and 1-version offline conversion.

#[cfg(kani)]
mod proofs;

pub const NUM_CELLS: usize = 4;
pub const NUM_CELLS_U8: u8 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkerClassification {
    Absent,
    Malformed,
    UnsupportedEpoch,
    PreviousEpoch9,
    CurrentEpoch1,
}

impl MarkerClassification {
    #[must_use]
    pub const fn is_current(self) -> bool {
        matches!(self, Self::CurrentEpoch1)
    }

    #[must_use]
    pub const fn is_convertible(self) -> bool {
        matches!(self, Self::PreviousEpoch9 | Self::CurrentEpoch1)
    }

    #[must_use]
    pub const fn refusal_names_converter(self) -> bool {
        !self.is_current()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    NodeAdmission,
    OfflineConversion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModelInputs {
    pub mode: Mode,
    pub source_marker: MarkerClassification,
    pub source_dir_empty: bool,
    pub dest_initially_empty: bool,
    pub paths_disjoint: bool,
    pub initial_source_contents: [u8; NUM_CELLS],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Admission,
    Copying,
    Verifying,
    CopyingRequiredFiles,
    DeletingScratch,
    RenamingMarker,
    PublishedPendingSync,
    NodeInitWritingTemp,
    NodeInitRenaming,
    NodeInitPendingSync,
    Terminal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Pending,
    Refused,
    PrepublicationFailure,
    PublicationUnknown,
    Success,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    RejectAdmission,
    ConvertAcceptAdmission,
    NodeOpenDirect,
    NodeInitStart,
    NodeInitWriteTempSuccess,
    NodeInitWriteTempFailure,
    NodeInitRenameSuccess,
    NodeInitRenameFailure,
    CopyCell,
    CorruptCopyCell(u8),
    VerifyCell,
    PrepubIoFailure,
    CopyRequiredFiles,
    DeleteScratchSuccess,
    PublishMarkerRename,
    FinalSyncSuccess,
    FinalSyncFailure,
    Stutter,
}

impl Action {
    pub const ALL: [Self; 18] = [
        Self::RejectAdmission,
        Self::ConvertAcceptAdmission,
        Self::NodeOpenDirect,
        Self::NodeInitStart,
        Self::NodeInitWriteTempSuccess,
        Self::NodeInitWriteTempFailure,
        Self::NodeInitRenameSuccess,
        Self::NodeInitRenameFailure,
        Self::CopyCell,
        Self::CorruptCopyCell(0xFF),
        Self::VerifyCell,
        Self::PrepubIoFailure,
        Self::CopyRequiredFiles,
        Self::DeleteScratchSuccess,
        Self::PublishMarkerRename,
        Self::FinalSyncSuccess,
        Self::FinalSyncFailure,
        Self::Stutter,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub inputs: ModelInputs,
    pub source_marker: MarkerClassification,
    pub source_contents: [u8; NUM_CELLS],
    pub dest_cells: [u8; NUM_CELLS],
    pub dest_marker: Option<MarkerClassification>,
    pub phase: Phase,
    pub outcome: Outcome,
    pub copy_cursor: u8,
    pub verify_cursor: u8,
    pub required_files_durable: bool,
    pub scratch_deleted: bool,
    pub observed_final_sync: bool,
}

impl State {
    #[must_use]
    pub const fn init(inputs: ModelInputs) -> Self {
        Self {
            inputs,
            source_marker: inputs.source_marker,
            source_contents: inputs.initial_source_contents,
            dest_cells: [0; NUM_CELLS],
            dest_marker: None,
            phase: Phase::Admission,
            outcome: Outcome::Pending,
            copy_cursor: 0,
            verify_cursor: 0,
            required_files_durable: false,
            scratch_deleted: false,
            observed_final_sync: false,
        }
    }

    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        !matches!(self.outcome, Outcome::Pending)
    }

    #[must_use]
    pub const fn engine_opened(&self) -> bool {
        matches!(self.outcome, Outcome::Success) && matches!(self.inputs.mode, Mode::NodeAdmission)
    }

    #[must_use]
    pub const fn has_success_receipt(&self) -> bool {
        matches!(self.outcome, Outcome::Success)
            && matches!(self.inputs.mode, Mode::OfflineConversion)
    }
}

fn can_reject_admission(state: &State) -> bool {
    match state.inputs.mode {
        Mode::NodeAdmission => {
            !state.source_marker.is_current()
                && !(state.source_marker == MarkerClassification::Absent
                    && state.inputs.source_dir_empty)
        }
        Mode::OfflineConversion => {
            !state.source_marker.is_convertible()
                || !state.inputs.dest_initially_empty
                || !state.inputs.paths_disjoint
        }
    }
}

fn step_admission(state: &State, action: Action) -> Option<State> {
    if !matches!(state.phase, Phase::Admission) {
        return None;
    }

    match action {
        Action::RejectAdmission => {
            if !can_reject_admission(state) {
                return None;
            }
            let mut next = *state;
            next.phase = Phase::Terminal;
            next.outcome = Outcome::Refused;
            Some(next)
        }
        Action::ConvertAcceptAdmission => {
            if !matches!(state.inputs.mode, Mode::OfflineConversion)
                || !state.source_marker.is_convertible()
                || !state.inputs.dest_initially_empty
                || !state.inputs.paths_disjoint
            {
                return None;
            }
            let mut next = *state;
            next.phase = Phase::Copying;
            next.copy_cursor = 0;
            Some(next)
        }
        Action::NodeOpenDirect => {
            if !matches!(state.inputs.mode, Mode::NodeAdmission)
                || !state.source_marker.is_current()
            {
                return None;
            }
            let mut next = *state;
            next.observed_final_sync = false;
            next.outcome = Outcome::Success;
            next.phase = Phase::Terminal;
            Some(next)
        }
        _ => None,
    }
}

fn step_node_init(state: &State, action: Action) -> Option<State> {
    match action {
        Action::NodeInitStart => {
            if !matches!(state.phase, Phase::Admission)
                || !matches!(state.inputs.mode, Mode::NodeAdmission)
                || state.source_marker != MarkerClassification::Absent
                || !state.inputs.source_dir_empty
            {
                return None;
            }
            let mut next = *state;
            next.phase = Phase::NodeInitWritingTemp;
            Some(next)
        }
        Action::NodeInitWriteTempSuccess => {
            if !matches!(state.phase, Phase::NodeInitWritingTemp) {
                return None;
            }
            let mut next = *state;
            next.phase = Phase::NodeInitRenaming;
            Some(next)
        }
        Action::NodeInitWriteTempFailure => {
            if !matches!(state.phase, Phase::NodeInitWritingTemp) {
                return None;
            }
            let mut next = *state;
            next.phase = Phase::Terminal;
            next.outcome = Outcome::PrepublicationFailure;
            Some(next)
        }
        Action::NodeInitRenameSuccess => {
            if !matches!(state.phase, Phase::NodeInitRenaming) {
                return None;
            }
            let mut next = *state;
            next.source_marker = MarkerClassification::CurrentEpoch1;
            next.phase = Phase::NodeInitPendingSync;
            Some(next)
        }
        Action::NodeInitRenameFailure => {
            if !matches!(state.phase, Phase::NodeInitRenaming) {
                return None;
            }
            let mut next = *state;
            next.phase = Phase::Terminal;
            next.outcome = Outcome::PrepublicationFailure;
            Some(next)
        }
        _ => None,
    }
}

fn step_conversion_copy(state: &State, action: Action) -> Option<State> {
    if !matches!(state.phase, Phase::Copying) || state.copy_cursor >= NUM_CELLS_U8 {
        return None;
    }

    match action {
        Action::CopyCell => {
            let idx = usize::from(state.copy_cursor);
            let mut next = *state;
            next.dest_cells[idx] = state.source_contents[idx];
            next.copy_cursor += 1;
            if next.copy_cursor == NUM_CELLS_U8 {
                next.phase = Phase::Verifying;
            }
            Some(next)
        }
        Action::CorruptCopyCell(corrupt_byte) => {
            let idx = usize::from(state.copy_cursor);
            let mut next = *state;
            next.dest_cells[idx] = corrupt_byte;
            next.copy_cursor += 1;
            if next.copy_cursor == NUM_CELLS_U8 {
                next.phase = Phase::Verifying;
            }
            Some(next)
        }
        _ => None,
    }
}

fn step_conversion_verify(state: &State, action: Action) -> Option<State> {
    if !matches!(action, Action::VerifyCell)
        || !matches!(state.phase, Phase::Verifying)
        || state.verify_cursor >= NUM_CELLS_U8
    {
        return None;
    }

    let idx = usize::from(state.verify_cursor);
    let mut next = *state;
    if next.dest_cells[idx] == next.source_contents[idx] {
        next.verify_cursor += 1;
        if next.verify_cursor == NUM_CELLS_U8 {
            next.phase = Phase::CopyingRequiredFiles;
        }
    } else {
        next.phase = Phase::Terminal;
        next.outcome = Outcome::PrepublicationFailure;
    }
    Some(next)
}

fn step_conversion_publish(state: &State, action: Action) -> Option<State> {
    match action {
        Action::PrepubIoFailure => {
            if !matches!(
                state.phase,
                Phase::Copying
                    | Phase::Verifying
                    | Phase::CopyingRequiredFiles
                    | Phase::DeletingScratch
                    | Phase::RenamingMarker
            ) {
                return None;
            }
            let mut next = *state;
            next.phase = Phase::Terminal;
            next.outcome = Outcome::PrepublicationFailure;
            Some(next)
        }
        Action::CopyRequiredFiles => {
            if !matches!(state.phase, Phase::CopyingRequiredFiles)
                || state.verify_cursor != NUM_CELLS_U8
            {
                return None;
            }
            let mut next = *state;
            next.required_files_durable = true;
            next.phase = Phase::DeletingScratch;
            Some(next)
        }
        Action::DeleteScratchSuccess => {
            if !matches!(state.phase, Phase::DeletingScratch) || !state.required_files_durable {
                return None;
            }
            let mut next = *state;
            next.scratch_deleted = true;
            next.phase = Phase::RenamingMarker;
            Some(next)
        }
        Action::PublishMarkerRename => {
            if !matches!(state.phase, Phase::RenamingMarker)
                || state.verify_cursor != NUM_CELLS_U8
                || !state.required_files_durable
                || !state.scratch_deleted
            {
                return None;
            }
            let mut next = *state;
            next.dest_marker = Some(MarkerClassification::CurrentEpoch1);
            next.phase = Phase::PublishedPendingSync;
            Some(next)
        }
        _ => None,
    }
}

fn step_final_sync(state: &State, action: Action) -> Option<State> {
    if !matches!(
        state.phase,
        Phase::PublishedPendingSync | Phase::NodeInitPendingSync
    ) {
        return None;
    }

    match action {
        Action::FinalSyncSuccess => {
            let mut next = *state;
            next.observed_final_sync = true;
            next.outcome = Outcome::Success;
            next.phase = Phase::Terminal;
            Some(next)
        }
        Action::FinalSyncFailure => {
            let mut next = *state;
            next.observed_final_sync = false;
            next.outcome = Outcome::PublicationUnknown;
            next.phase = Phase::Terminal;
            Some(next)
        }
        _ => None,
    }
}

// RCV-09
#[must_use]
pub fn step(state: &State, action: Action) -> State {
    if state.is_terminal() {
        return *state;
    }

    if let Some(next) = step_admission(state, action) {
        return next;
    }
    if let Some(next) = step_node_init(state, action) {
        return next;
    }
    if let Some(next) = step_conversion_copy(state, action) {
        return next;
    }
    if let Some(next) = step_conversion_verify(state, action) {
        return next;
    }
    if let Some(next) = step_conversion_publish(state, action) {
        return next;
    }
    if let Some(next) = step_final_sync(state, action) {
        return next;
    }

    *state
}

fn is_source_contents_intact(state: &State) -> bool {
    state.source_contents == state.inputs.initial_source_contents
}

fn is_terminal_coherent(state: &State) -> bool {
    (state.phase == Phase::Terminal) == !matches!(state.outcome, Outcome::Pending)
}

fn is_verified_prefix(dest: &[u8; NUM_CELLS], src: &[u8; NUM_CELLS], verify_cursor: u8) -> bool {
    match verify_cursor {
        0 => true,
        1 => dest[0] == src[0],
        2 => dest[0] == src[0] && dest[1] == src[1],
        3 => dest[0] == src[0] && dest[1] == src[1] && dest[2] == src[2],
        4 => dest == src,
        _ => false,
    }
}

fn is_node_admission_terminal_coherent(state: &State) -> bool {
    match state.outcome {
        Outcome::Refused => {
            state.inputs.source_marker != MarkerClassification::CurrentEpoch1
                && !(state.inputs.source_marker == MarkerClassification::Absent
                    && state.inputs.source_dir_empty)
                && state.source_marker == state.inputs.source_marker
                && !state.observed_final_sync
        }
        Outcome::PrepublicationFailure => {
            state.inputs.source_marker == MarkerClassification::Absent
                && state.inputs.source_dir_empty
                && state.source_marker == MarkerClassification::Absent
                && !state.observed_final_sync
        }
        Outcome::Success => {
            state.source_marker == MarkerClassification::CurrentEpoch1
                && if state.inputs.source_marker == MarkerClassification::CurrentEpoch1 {
                    !state.observed_final_sync
                } else if state.inputs.source_marker == MarkerClassification::Absent
                    && state.inputs.source_dir_empty
                {
                    state.observed_final_sync
                } else {
                    false
                }
        }
        Outcome::PublicationUnknown => {
            state.inputs.source_marker == MarkerClassification::Absent
                && state.inputs.source_dir_empty
                && state.source_marker == MarkerClassification::CurrentEpoch1
                && !state.observed_final_sync
        }
        Outcome::Pending => false,
    }
}

fn is_node_admission_coherent(state: &State) -> bool {
    if state.inputs.mode != Mode::NodeAdmission {
        return false;
    }

    if state.dest_marker.is_some()
        || state.dest_cells != [0; NUM_CELLS]
        || state.copy_cursor != 0
        || state.verify_cursor != 0
        || state.required_files_durable
        || state.scratch_deleted
    {
        return false;
    }

    match state.phase {
        Phase::Admission => {
            state.source_marker == state.inputs.source_marker && !state.observed_final_sync
        }
        Phase::NodeInitWritingTemp | Phase::NodeInitRenaming => {
            state.inputs.source_marker == MarkerClassification::Absent
                && state.inputs.source_dir_empty
                && state.source_marker == MarkerClassification::Absent
                && !state.observed_final_sync
        }
        Phase::NodeInitPendingSync => {
            state.inputs.source_marker == MarkerClassification::Absent
                && state.inputs.source_dir_empty
                && state.source_marker == MarkerClassification::CurrentEpoch1
                && !state.observed_final_sync
        }
        Phase::Terminal => is_node_admission_terminal_coherent(state),
        Phase::Copying
        | Phase::Verifying
        | Phase::CopyingRequiredFiles
        | Phase::DeletingScratch
        | Phase::RenamingMarker
        | Phase::PublishedPendingSync => false,
    }
}

fn is_conversion_terminal_coherent(state: &State) -> bool {
    match state.outcome {
        Outcome::Refused => {
            state.dest_marker.is_none()
                && state.dest_cells == [0; NUM_CELLS]
                && state.copy_cursor == 0
                && state.verify_cursor == 0
                && !state.required_files_durable
                && !state.scratch_deleted
                && !state.observed_final_sync
        }
        Outcome::PrepublicationFailure => {
            state.dest_marker.is_none()
                && !state.observed_final_sync
                && is_verified_prefix(
                    &state.dest_cells,
                    &state.source_contents,
                    state.verify_cursor,
                )
                && (!state.scratch_deleted || state.required_files_durable)
        }
        Outcome::PublicationUnknown => {
            state.copy_cursor == NUM_CELLS_U8
                && state.verify_cursor == NUM_CELLS_U8
                && state.dest_cells == state.source_contents
                && state.dest_marker == Some(MarkerClassification::CurrentEpoch1)
                && state.required_files_durable
                && state.scratch_deleted
                && !state.observed_final_sync
        }
        Outcome::Success => {
            state.copy_cursor == NUM_CELLS_U8
                && state.verify_cursor == NUM_CELLS_U8
                && state.dest_cells == state.source_contents
                && state.dest_marker == Some(MarkerClassification::CurrentEpoch1)
                && state.required_files_durable
                && state.scratch_deleted
                && state.observed_final_sync
        }
        Outcome::Pending => false,
    }
}

fn is_conversion_coherent(state: &State) -> bool {
    if state.inputs.mode != Mode::OfflineConversion {
        return false;
    }

    if state.source_marker != state.inputs.source_marker {
        return false;
    }

    if matches!(
        state.phase,
        Phase::NodeInitWritingTemp | Phase::NodeInitRenaming | Phase::NodeInitPendingSync
    ) {
        return false;
    }

    let convertible_inputs = state.inputs.source_marker.is_convertible()
        && state.inputs.dest_initially_empty
        && state.inputs.paths_disjoint;
    if !convertible_inputs {
        let clean_dest = state.dest_marker.is_none()
            && state.dest_cells == [0; NUM_CELLS]
            && state.copy_cursor == 0
            && state.verify_cursor == 0
            && !state.required_files_durable
            && !state.scratch_deleted
            && !state.observed_final_sync;
        return clean_dest
            && match state.phase {
                Phase::Admission => matches!(state.outcome, Outcome::Pending),
                Phase::Terminal => matches!(state.outcome, Outcome::Refused),
                _ => false,
            };
    }

    if state.copy_cursor > NUM_CELLS_U8
        || state.verify_cursor > NUM_CELLS_U8
        || state.verify_cursor > state.copy_cursor
    {
        return false;
    }

    match state.phase {
        Phase::Admission => {
            state.dest_marker.is_none()
                && state.dest_cells == [0; NUM_CELLS]
                && state.copy_cursor == 0
                && state.verify_cursor == 0
                && !state.required_files_durable
                && !state.scratch_deleted
                && !state.observed_final_sync
        }
        Phase::Copying => {
            state.copy_cursor < NUM_CELLS_U8
                && state.verify_cursor == 0
                && state.dest_marker.is_none()
                && !state.required_files_durable
                && !state.scratch_deleted
                && !state.observed_final_sync
        }
        Phase::Verifying => {
            state.copy_cursor == NUM_CELLS_U8
                && state.verify_cursor < NUM_CELLS_U8
                && is_verified_prefix(
                    &state.dest_cells,
                    &state.source_contents,
                    state.verify_cursor,
                )
                && state.dest_marker.is_none()
                && !state.required_files_durable
                && !state.scratch_deleted
                && !state.observed_final_sync
        }
        Phase::CopyingRequiredFiles => {
            state.copy_cursor == NUM_CELLS_U8
                && state.verify_cursor == NUM_CELLS_U8
                && state.dest_cells == state.source_contents
                && state.dest_marker.is_none()
                && !state.required_files_durable
                && !state.scratch_deleted
                && !state.observed_final_sync
        }
        Phase::DeletingScratch => {
            state.copy_cursor == NUM_CELLS_U8
                && state.verify_cursor == NUM_CELLS_U8
                && state.dest_cells == state.source_contents
                && state.dest_marker.is_none()
                && state.required_files_durable
                && !state.scratch_deleted
                && !state.observed_final_sync
        }
        Phase::RenamingMarker => {
            state.copy_cursor == NUM_CELLS_U8
                && state.verify_cursor == NUM_CELLS_U8
                && state.dest_cells == state.source_contents
                && state.dest_marker.is_none()
                && state.required_files_durable
                && state.scratch_deleted
                && !state.observed_final_sync
        }
        Phase::PublishedPendingSync => {
            state.copy_cursor == NUM_CELLS_U8
                && state.verify_cursor == NUM_CELLS_U8
                && state.dest_cells == state.source_contents
                && state.dest_marker == Some(MarkerClassification::CurrentEpoch1)
                && state.required_files_durable
                && state.scratch_deleted
                && !state.observed_final_sync
        }
        Phase::Terminal => is_conversion_terminal_coherent(state),
        Phase::NodeInitWritingTemp | Phase::NodeInitRenaming | Phase::NodeInitPendingSync => false,
    }
}

// RCV-09, RCV-10
#[must_use]
pub fn safety(state: &State) -> bool {
    is_source_contents_intact(state)
        && is_terminal_coherent(state)
        && match state.inputs.mode {
            Mode::NodeAdmission => is_node_admission_coherent(state),
            Mode::OfflineConversion => is_conversion_coherent(state),
        }
}

#[cfg(test)]
mod tests {
    use super::{
        Action, MarkerClassification, Mode, ModelInputs, NUM_CELLS, Outcome, Phase, State, safety,
        step,
    };

    fn converter_inputs(marker: MarkerClassification) -> ModelInputs {
        ModelInputs {
            mode: Mode::OfflineConversion,
            source_marker: marker,
            source_dir_empty: false,
            dest_initially_empty: true,
            paths_disjoint: true,
            initial_source_contents: [5, 6, 7, 8],
        }
    }

    fn node_inputs(marker: MarkerClassification, dir_empty: bool) -> ModelInputs {
        ModelInputs {
            mode: Mode::NodeAdmission,
            source_marker: marker,
            source_dir_empty: dir_empty,
            dest_initially_empty: false,
            paths_disjoint: false,
            initial_source_contents: [10, 20, 30, 40],
        }
    }

    fn copy_and_verify(mut s: State) -> State {
        for _ in 0..NUM_CELLS {
            s = step(&s, Action::CopyCell);
        }
        for _ in 0..NUM_CELLS {
            s = step(&s, Action::VerifyCell);
        }
        s
    }

    fn run_pipeline(mut s: State) -> State {
        s = step(&s, Action::ConvertAcceptAdmission);
        s = copy_and_verify(s);
        s = step(&s, Action::CopyRequiredFiles);
        s = step(&s, Action::DeleteScratchSuccess);
        s = step(&s, Action::PublishMarkerRename);
        s
    }

    fn state_at_stage(stage: Phase) -> State {
        let mut s = State::init(converter_inputs(MarkerClassification::PreviousEpoch9));
        s = step(&s, Action::ConvertAcceptAdmission);
        if stage == Phase::Copying {
            return step(&s, Action::CopyCell);
        }
        for _ in 0..NUM_CELLS {
            s = step(&s, Action::CopyCell);
        }
        if stage == Phase::Verifying {
            return step(&s, Action::VerifyCell);
        }
        for _ in 0..NUM_CELLS {
            s = step(&s, Action::VerifyCell);
        }
        if stage == Phase::CopyingRequiredFiles {
            return s;
        }
        s = step(&s, Action::CopyRequiredFiles);
        if stage == Phase::DeletingScratch {
            return s;
        }
        s = step(&s, Action::DeleteScratchSuccess);
        if stage == Phase::RenamingMarker {
            return s;
        }
        s = step(&s, Action::PublishMarkerRename);
        if stage == Phase::PublishedPendingSync {
            return s;
        }
        s
    }

    // RCV-09
    #[test]
    fn node_exact_current_opens_without_alteration() {
        let inputs = node_inputs(MarkerClassification::CurrentEpoch1, false);
        let s0 = State::init(inputs);
        assert!(safety(&s0));
        let s1 = step(&s0, Action::NodeOpenDirect);
        assert!(safety(&s1));
        assert_eq!(s1.outcome, Outcome::Success);
        assert!(s1.engine_opened());
        assert_eq!(s1.source_marker, MarkerClassification::CurrentEpoch1);
        assert_eq!(s1.source_contents, [10, 20, 30, 40]);
        assert_eq!(s1.dest_marker, None);
        assert!(!s1.observed_final_sync);
    }

    // RCV-09
    #[test]
    fn node_absent_empty_initializes_marker_and_opens() {
        let inputs = node_inputs(MarkerClassification::Absent, true);
        let s0 = State::init(inputs);
        assert!(safety(&s0));
        let s1 = step(&s0, Action::NodeInitStart);
        assert!(safety(&s1));
        assert_eq!(s1.phase, Phase::NodeInitWritingTemp);
        assert_eq!(s1.source_marker, MarkerClassification::Absent);

        let s2 = step(&s1, Action::NodeInitWriteTempSuccess);
        assert!(safety(&s2));
        assert_eq!(s2.phase, Phase::NodeInitRenaming);

        let s3 = step(&s2, Action::NodeInitRenameSuccess);
        assert!(safety(&s3));
        assert_eq!(s3.phase, Phase::NodeInitPendingSync);
        assert_eq!(s3.source_marker, MarkerClassification::CurrentEpoch1);
        assert!(!s3.engine_opened());

        let s4 = step(&s3, Action::FinalSyncSuccess);
        assert!(safety(&s4));
        assert_eq!(s4.outcome, Outcome::Success);
        assert!(s4.engine_opened());
        assert_eq!(s4.source_marker, MarkerClassification::CurrentEpoch1);
        assert_eq!(s4.source_contents, [10, 20, 30, 40]);
        assert!(s4.observed_final_sync);
    }

    // RCV-09
    #[test]
    fn node_absent_empty_init_failures_and_final_sync_ambiguity() {
        let inputs = node_inputs(MarkerClassification::Absent, true);
        let s0 = State::init(inputs);
        let s1 = step(&s0, Action::NodeInitStart);
        let s_temp_fail = step(&s1, Action::NodeInitWriteTempFailure);
        assert!(safety(&s_temp_fail));
        assert_eq!(s_temp_fail.outcome, Outcome::PrepublicationFailure);
        assert_eq!(s_temp_fail.source_marker, MarkerClassification::Absent);

        let s2 = step(&s1, Action::NodeInitWriteTempSuccess);
        let s_rename_fail = step(&s2, Action::NodeInitRenameFailure);
        assert!(safety(&s_rename_fail));
        assert_eq!(s_rename_fail.outcome, Outcome::PrepublicationFailure);
        assert_eq!(s_rename_fail.source_marker, MarkerClassification::Absent);

        let s3 = step(&s2, Action::NodeInitRenameSuccess);
        let s4 = step(&s3, Action::FinalSyncFailure);
        assert!(safety(&s4));
        assert_eq!(s4.outcome, Outcome::PublicationUnknown);
        assert_eq!(s4.source_marker, MarkerClassification::CurrentEpoch1);
        assert!(!s4.engine_opened());
        assert!(!s4.observed_final_sync);
    }

    // RCV-09
    #[test]
    fn node_refuses_all_non_current_marker_classes() {
        let non_current_cases = [
            (MarkerClassification::Absent, false),
            (MarkerClassification::Malformed, true),
            (MarkerClassification::Malformed, false),
            (MarkerClassification::UnsupportedEpoch, true),
            (MarkerClassification::UnsupportedEpoch, false),
            (MarkerClassification::PreviousEpoch9, true),
            (MarkerClassification::PreviousEpoch9, false),
        ];

        for (marker, empty) in non_current_cases {
            assert!(marker.refusal_names_converter());
            let inputs = node_inputs(marker, empty);
            let s0 = State::init(inputs);
            assert!(safety(&s0));
            assert_eq!(step(&s0, Action::NodeOpenDirect), s0);
            assert_eq!(step(&s0, Action::NodeInitStart), s0);
            let s1 = step(&s0, Action::RejectAdmission);
            assert!(safety(&s1));
            assert_eq!(s1.outcome, Outcome::Refused);
            assert_eq!(s1.source_marker, marker);
            assert_eq!(s1.source_contents, [10, 20, 30, 40]);
            assert!(!s1.engine_opened());
            assert!(!marker.is_current());
        }

        assert!(MarkerClassification::CurrentEpoch1.is_current());
        assert!(!MarkerClassification::CurrentEpoch1.refusal_names_converter());
    }

    // RCV-09
    #[test]
    fn converter_refuses_non_convertible_and_invalid_roots() {
        for marker in [
            MarkerClassification::Absent,
            MarkerClassification::Malformed,
            MarkerClassification::UnsupportedEpoch,
        ] {
            assert!(!marker.is_convertible());
            let s0 = State::init(converter_inputs(marker));
            assert!(safety(&s0));
            assert_eq!(step(&s0, Action::ConvertAcceptAdmission), s0);
            let s1 = step(&s0, Action::RejectAdmission);
            assert!(safety(&s1));
            assert_eq!(s1.outcome, Outcome::Refused);
            assert_eq!(s1.dest_marker, None);
        }

        for inputs in [
            ModelInputs {
                paths_disjoint: false,
                ..converter_inputs(MarkerClassification::PreviousEpoch9)
            },
            ModelInputs {
                dest_initially_empty: false,
                ..converter_inputs(MarkerClassification::PreviousEpoch9)
            },
        ] {
            let s0 = State::init(inputs);
            let s1 = step(&s0, Action::RejectAdmission);
            assert!(safety(&s1));
            assert_eq!(s1.outcome, Outcome::Refused);
            assert_eq!(s1.dest_marker, None);
        }
    }

    // RCV-09, RCV-10
    #[test]
    fn converter_migrates_previous_and_current_epochs_without_changing_source() {
        for marker in [
            MarkerClassification::PreviousEpoch9,
            MarkerClassification::CurrentEpoch1,
        ] {
            assert!(marker.is_convertible());
            let initial = State::init(converter_inputs(marker));
            assert!(safety(&initial));
            let published = run_pipeline(initial);
            assert!(safety(&published));
            assert_eq!(
                published.dest_marker,
                Some(MarkerClassification::CurrentEpoch1)
            );
            assert!(!published.has_success_receipt());

            let unknown = step(&published, Action::FinalSyncFailure);
            assert!(safety(&unknown));
            assert_eq!(unknown.outcome, Outcome::PublicationUnknown);

            let ok = step(&published, Action::FinalSyncSuccess);
            assert!(safety(&ok));
            assert_eq!(ok.outcome, Outcome::Success);
            assert_eq!(ok.dest_marker, Some(MarkerClassification::CurrentEpoch1));
            assert_eq!(ok.dest_cells, [5, 6, 7, 8]);
            assert!(ok.required_files_durable);
            assert!(ok.scratch_deleted);
            assert!(ok.has_success_receipt());
            assert!(ok.observed_final_sync);
            assert_eq!(ok.source_marker, marker);
            assert_eq!(ok.source_contents, [5, 6, 7, 8]);
        }
    }

    // RCV-09
    #[test]
    fn converter_corruption_and_prepublication_io_failures() {
        for corrupt_idx in 0..NUM_CELLS {
            let mut s = State::init(converter_inputs(MarkerClassification::PreviousEpoch9));
            s = step(&s, Action::ConvertAcceptAdmission);
            for cell in 0..NUM_CELLS {
                s = if cell == corrupt_idx {
                    step(&s, Action::CorruptCopyCell(99))
                } else {
                    step(&s, Action::CopyCell)
                };
                assert!(safety(&s));
            }
            for _ in 0..corrupt_idx {
                s = step(&s, Action::VerifyCell);
                assert!(safety(&s));
            }
            s = step(&s, Action::VerifyCell);
            assert!(safety(&s));
            assert_eq!(s.outcome, Outcome::PrepublicationFailure);
            assert_eq!(s.dest_marker, None);
        }

        for stage in [
            Phase::Copying,
            Phase::Verifying,
            Phase::CopyingRequiredFiles,
            Phase::DeletingScratch,
            Phase::RenamingMarker,
        ] {
            let mut s = state_at_stage(stage);
            assert_eq!(s.phase, stage);
            s = step(&s, Action::PrepubIoFailure);
            assert!(safety(&s));
            assert_eq!(s.outcome, Outcome::PrepublicationFailure);
            assert_eq!(s.dest_marker, None);
        }
    }

    // RCV-09, RCV-10
    #[test]
    fn terminal_outcomes_and_invalid_actions_stutter() {
        let mut s = State::init(converter_inputs(MarkerClassification::CurrentEpoch1));
        for action in [
            Action::PublishMarkerRename,
            Action::DeleteScratchSuccess,
            Action::CopyRequiredFiles,
            Action::FinalSyncSuccess,
            Action::FinalSyncFailure,
            Action::Stutter,
        ] {
            assert_eq!(step(&s, action), s);
        }
        s = run_pipeline(s);
        s = step(&s, Action::FinalSyncSuccess);
        assert!(s.is_terminal());
        for action in Action::ALL {
            assert_eq!(step(&s, action), s);
        }
    }
}
