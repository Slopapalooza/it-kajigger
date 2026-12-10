//! H28 (gate review, rerun ruling item 1): the observer gives the prompt's desktop no input. This check fails the
//! test run when a source file of the observer (everything in `observer/` and `sys/uia.rs`) names an input, focus,
//! or window-message API, or a UI Automation action. The one allowed action is H21's: a single `Invoke` of the
//! prompt's own "Show more details" link in `sys/uia.rs`, made only after `observer::may_open` passed on a fresh
//! walk (our tile in the credentials list, selected, with keyboard focus). The elevation provider has the same check
//! (`jit-elevprov/src/h28.rs`), with no exception.

use std::path::{Path, PathBuf};

/// Win32 input, focus, foreground and window-message calls, the keyboard and mouse module, and UI Automation
/// patterns and methods that act on an element. Whole words, outside `//` comments.
const FORBIDDEN: &[&str] = &[
    "SendInput",
    "mouse_event",
    "keybd_event",
    "SetCursorPos",
    "SetPhysicalCursorPos",
    "BlockInput",
    "SetFocus",
    "SetForegroundWindow",
    "LockSetForegroundWindow",
    "AllowSetForegroundWindow",
    "SetActiveWindow",
    "BringWindowToTop",
    "SwitchToThisWindow",
    "AttachThreadInput",
    "SetWindowPos",
    "ShowWindow",
    "PostMessage",
    "PostMessageW",
    "PostMessageA",
    "PostThreadMessageW",
    "SendMessage",
    "SendMessageW",
    "SendMessageA",
    "SendMessageTimeoutW",
    "SendNotifyMessageW",
    "KeyboardAndMouse",
    "Win32_UI_Input_KeyboardAndMouse",
    "IUIAutomationTogglePattern",
    "IUIAutomationExpandCollapsePattern",
    "IUIAutomationValuePattern",
    "IUIAutomationLegacyIAccessiblePattern",
    "IUIAutomationScrollItemPattern",
    "IUIAutomationScrollPattern",
    "IUIAutomationTransformPattern",
    "IUIAutomationWindowPattern",
    "IUIAutomationTextEditPattern",
    "IUIAutomationVirtualizedItemPattern",
    "Select",
    "AddToSelection",
    "RemoveFromSelection",
    "Toggle",
    "Expand",
    "Collapse",
    "SetValue",
    "DoDefaultAction",
    "ScrollIntoView",
    "Realize",
    "SetWindowVisualState",
];

/// The one allowed action, H21's.
const INVOKE: &str = "Invoke";

/// The source without `//` comments (doc comments included), so the rules can be written about.
fn code_of(source: &str) -> String {
    source
        .lines()
        .map(|line| line.find("//").map_or(line, |at| &line[..at]))
        .collect::<Vec<_>>()
        .join("\n")
}

/// How often `word` appears as a whole identifier in `code`.
pub(crate) fn count_word(code: &str, word: &str) -> usize {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    code.match_indices(word)
        .filter(|(at, _)| {
            let before = code[..*at].chars().next_back();
            let after = code[at + word.len()..].chars().next();
            !before.is_some_and(ident) && !after.is_some_and(ident)
        })
        .count()
}

fn sources() -> Vec<PathBuf> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files: Vec<PathBuf> = std::fs::read_dir(src.join("observer"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "rs") && !p.ends_with("h28.rs"))
        .collect();
    files.push(src.join("sys").join("uia.rs"));
    files.sort();
    files
}

#[test]
fn the_observer_names_no_input_focus_or_message_api() {
    let files = sources();
    assert!(files.len() >= 3, "{files:?}");
    let mut found = Vec::new();
    for path in &files {
        let code = code_of(&std::fs::read_to_string(path).unwrap());
        for word in FORBIDDEN {
            if count_word(&code, word) > 0 {
                found.push(format!("{}: {word}", path.display()));
            }
        }
    }
    assert!(
        found.is_empty(),
        "H28: the observer must give the prompt no input: {found:#?}"
    );
}

#[test]
fn the_one_action_is_the_guarded_details_invoke() {
    let mut invokes = Vec::new();
    for path in sources() {
        let code = code_of(&std::fs::read_to_string(&path).unwrap());
        let n = count_word(&code, INVOKE);
        if n > 0 {
            invokes.push((path.file_name().unwrap().to_string_lossy().into_owned(), n, code));
        }
    }
    assert_eq!(invokes.len(), 1, "only sys/uia.rs invokes anything");
    let (file, n, code) = &invokes[0];
    assert_eq!((file.as_str(), *n), ("uia.rs", 1), "one invoke, in sys/uia.rs");
    // The guard comes first: fresh walks, `may_open` on each (through `guard_check`, lab 0.1.29) until it passes or its
    // window ends, a failed guard returning, then the details link, then the tile read again (B7), then the invoke.
    let at = |needle: &str| code.find(needle).unwrap_or_else(|| panic!("{needle} is missing"));
    let guard = at("observer::guard_check(");
    let failed = at("if let Err(why) = settled.passed");
    let link = at("observer::DETAILS_LINK_ID");
    assert!(
        guard < failed && failed < link,
        "a guard that never passed returns before the link"
    );
    let reread = at("if !selected_and_focused(item)");
    let invoke = at(".Invoke()");
    assert!(guard < link && link < invoke, "the invoke follows the H21 guard");
    assert!(reread < invoke, "the tile is read again right before the invoke (B7)");
}

#[test]
fn whole_words_only() {
    assert_eq!(count_word("p.Invoke()", "Invoke"), 1);
    assert_eq!(
        count_word("IUIAutomationInvokePattern UIA_InvokePatternId", "Invoke"),
        0
    );
    assert_eq!(count_word("SetFocusX _SetFocus SetFocus(", "SetFocus"), 1);
    assert_eq!(code_of("a(); // SendInput\n/// SetFocus\nb();"), "a(); \n\nb();");
}
