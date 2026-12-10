//! H28 (gate review, rerun ruling item 1): the elevation provider gives the prompt no input. This check fails the
//! test run when a source file of the provider (everything in `src/`) names an input, focus, or window-message API,
//! or UI Automation at all. The provider has no exception: H21's single guarded invoke of "Show more details" is the
//! broker's observer's (`jit-broker/src/observer/h28.rs`), never the provider's.

use std::path::{Path, PathBuf};

/// Win32 input, focus, foreground and window-message calls, the keyboard and mouse module, and UI Automation
/// patterns and methods that act on an element. Whole words, outside `//` comments.
const FORBIDDEN: &[&str] = &[
    "CUIAutomation",
    "IUIAutomation",
    "Invoke",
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

/// The source without `//` comments (doc comments included), so the rules can be written about.
fn code_of(source: &str) -> String {
    source
        .lines()
        .map(|line| line.find("//").map_or(line, |at| &line[..at]))
        .collect::<Vec<_>>()
        .join("\n")
}

/// How often `word` appears as a whole identifier in `code`.
fn count_word(code: &str, word: &str) -> usize {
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
    let mut files: Vec<PathBuf> = std::fs::read_dir(src)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "rs") && !p.ends_with("h28.rs"))
        .collect();
    files.sort();
    files
}

#[test]
fn the_provider_names_no_input_focus_message_or_automation_api() {
    let files = sources();
    assert!(files.len() >= 8, "{files:?}");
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
        "H28: the provider must give the prompt no input: {found:#?}"
    );
}

#[test]
fn whole_words_only() {
    assert_eq!(count_word("SetFocusX _SetFocus SetFocus(", "SetFocus"), 1);
    assert_eq!(code_of("a(); // SendInput\n/// SetFocus\nb();"), "a(); \n\nb();");
}
