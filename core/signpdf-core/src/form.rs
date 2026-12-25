//! Smart fields, from envelope schema version 16: a field's **name** (the data label the sender
//! gave it, ESG-E13), the **condition** that shows it only when other answers fit (ESG-E21) and
//! a value the sender **prefilled** (ESG-E19). All three are part of the prepared terms.
//!
//! A field whose condition does not hold is *hidden*: it has no value, is not drawn, is not
//! required and is not computed. A test that reads a hidden field sees no answer. The signer's
//! engine works out which fields are hidden from the answers it signs, and the verifier works it
//! out again from the sealed answers of every signed revision ([`hidden_fields`]).
//!
//! Conditions read fields by **id**, and radio groups by their group name, like formulas: the
//! names are for people (the certificate, the verifier), so renaming a field never breaks a rule.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::conditions::{Condition, NumberComparison, CODE_LATER_RECIPIENT, CODE_LOOP};
use crate::decimal::Decimal;
use crate::formula::Formula;
use crate::model::{Field, FieldType, SigningOrder};

/// How the tests of a condition combine.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConditionMatch {
    /// Every test must fit.
    All,
    /// One test is enough.
    Any,
}

/// One test of a condition, on the field it reads.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TestKind {
    /// A checkbox is ticked.
    IsTicked,
    /// A checkbox is not ticked (or not answered).
    IsNotTicked,
    /// The answer is `value`: an option, an exact text, or a number compared as a decimal.
    Is,
    /// The answer is not `value` (true when there is no answer).
    IsNot,
    /// A choice's answer is one of `values`.
    IsOneOf,
    /// There is an answer (an attachment: a file).
    IsFilledIn,
    /// There is no answer.
    IsEmpty,
    /// A number is more than `value`.
    MoreThan,
    /// A number is at least `value`.
    AtLeast,
    /// A number is less than `value`.
    LessThan,
    /// A number is at most `value`.
    AtMost,
}

/// One test: the field it reads (a field id, or a radio group's name), the test and its value or
/// values.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConditionTest {
    pub field: String,
    pub test: TestKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
}

/// A field's condition (envelope schema 16, the field's `condition`): one to
/// [`MAX_CONDITION_TESTS`] tests, all of which, or any of which, must fit for the field to show.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FieldCondition {
    #[serde(rename = "match")]
    pub match_: ConditionMatch,
    pub tests: Vec<ConditionTest>,
}

/// A value the sender filled in before sending (envelope schema 16, the field's `prefill`), in the
/// form the envelope stores it. Locked unless `signer_can_change`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Prefill {
    pub value: String,
    #[serde(default)]
    pub signer_can_change: bool,
}

/// Most characters in a field name.
pub const MAX_NAME_LEN: usize = 60;
/// Most tests in one condition.
pub const MAX_CONDITION_TESTS: usize = 10;
/// Most options one `is_one_of` test lists.
pub const MAX_TEST_VALUES: usize = 50;
/// Most characters in a test's value.
pub const MAX_TEST_VALUE_LEN: usize = 500;

/// Code: a field name is empty, too long, padded, holds a brace or a control character, names a
/// radio option, or is taken.
pub const CODE_FIELD_NAME: &str = "field_name";
/// Code: a condition on a field that cannot be hidden, or radio options of one group with
/// different conditions.
pub const CODE_CONDITION_NOT_ALLOWED: &str = "condition_not_allowed";
/// Code: a test that does not fit the field it reads, or a wrong value, option or count.
pub const CODE_CONDITION_TEST: &str = "condition_test";
/// Code: a prefilled value on a field that takes none.
pub const CODE_PREFILL_NOT_ALLOWED: &str = "prefill_not_allowed";
/// Code: a prefilled value the field would refuse.
pub const CODE_PREFILL_VALUE: &str = "prefill_value";
/// Code (signing): a value or file for a field its condition hides.
pub const CODE_HIDDEN_VALUE: &str = "condition_hidden_value";
/// Code (signing): a value other than the sender's for a locked prefilled field.
pub const CODE_PREFILL_LOCKED: &str = "prefill_locked";

/// Why a field's name, condition or prefilled value cannot be prepared: the field, a stable code
/// (catalogued in [`crate::messages`]) and an English sentence that follows "field X ".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldRuleError {
    pub field: String,
    pub code: &'static str,
    pub message: String,
}

impl fmt::Display for FieldRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "field {} {}", self.field, self.message)
    }
}

impl std::error::Error for FieldRuleError {}

/// Whether `f` uses a member of envelope schema 16.
pub fn uses_smart_fields(f: &Field) -> bool {
    f.name.is_some() || f.condition.is_some() || f.prefill.is_some()
}

/// Signature, initials and date fields: the engine fills them, nothing reads them by name, so
/// their names may repeat (the editor's "the Name never blocks").
fn lenient(f: &Field) -> bool {
    matches!(
        f.field_type,
        FieldType::Signature | FieldType::Initials | FieldType::Date
    )
}

/// The trimmed caption of a radio option.
fn caption(f: &Field) -> String {
    f.label.as_deref().unwrap_or_default().trim().to_string()
}

/// What a test can read.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Checkbox,
    /// A dropdown or a radio group, with its options.
    Choice(Vec<String>),
    Text,
    Number,
    Attachment,
}

/// The field or radio group a test reads.
struct Reading<'a> {
    kind: Kind,
    signer: &'a str,
    /// The fields behind it: the field, or every option of the group.
    members: Vec<&'a Field>,
    /// A radio group.
    group: bool,
}

fn reading<'a>(
    fields: &'a [Field],
    reference: &str,
) -> Result<Reading<'a>, (&'static str, String)> {
    if let Some(f) = fields.iter().find(|f| f.id == reference) {
        let kind = match f.field_type {
            FieldType::Checkbox => Kind::Checkbox,
            FieldType::Dropdown => Kind::Choice(f.options.clone().unwrap_or_default()),
            FieldType::Text | FieldType::Multiline => Kind::Text,
            FieldType::Number | FieldType::Formula => Kind::Number,
            FieldType::Attachment => Kind::Attachment,
            FieldType::Radio => {
                return Err((
                    CODE_CONDITION_TEST,
                    format!(
                        "reads {{{reference}}}, one option of a radio group: a condition reads \
                         the group by its name"
                    ),
                ))
            }
            FieldType::Signature | FieldType::Initials | FieldType::Date | FieldType::Payment => {
                return Err((
                    CODE_CONDITION_TEST,
                    format!("reads {{{reference}}}, which holds no answer to test"),
                ))
            }
        };
        return Ok(Reading {
            kind,
            signer: &f.assigned_signer,
            members: vec![f],
            group: false,
        });
    }
    let members: Vec<&Field> = fields
        .iter()
        .filter(|f| f.field_type == FieldType::Radio && f.group.as_deref() == Some(reference))
        .collect();
    match members.first() {
        Some(first) => Ok(Reading {
            kind: Kind::Choice(members.iter().map(|o| caption(o)).collect()),
            signer: &first.assigned_signer,
            members,
            group: true,
        }),
        None => Err((
            crate::conditions::CODE_UNKNOWN_FIELD,
            format!("reads {{{reference}}}, which is neither a field nor a radio group"),
        )),
    }
}

/// The condition of `spec` as the engine evaluates it, reading each test's field by its
/// reference. Fails when a test does not fit the field it reads.
fn compile(fields: &[Field], spec: &FieldCondition) -> Result<Condition, (&'static str, String)> {
    let bad = |m: String| (CODE_CONDITION_TEST, m);
    if spec.tests.is_empty() || spec.tests.len() > MAX_CONDITION_TESTS {
        return Err(bad(format!(
            "has a condition with {} tests: write 1 to {MAX_CONDITION_TESTS}",
            spec.tests.len()
        )));
    }
    let mut out = Vec::with_capacity(spec.tests.len());
    for t in &spec.tests {
        let r = reading(fields, &t.field)?;
        let reference = t.field.as_str();
        let name = || format!("{{{reference}}}");
        let field = t.field.clone();
        let no_value = |t: &ConditionTest| -> Result<(), (&'static str, String)> {
            if t.value.is_some() || t.values.is_some() {
                return Err(bad(format!("has a test on {} that takes no value", name())));
            }
            Ok(())
        };
        let one_value = |t: &ConditionTest| -> Result<String, (&'static str, String)> {
            match (&t.value, &t.values) {
                (Some(v), None) if v.chars().count() <= MAX_TEST_VALUE_LEN => Ok(v.clone()),
                (Some(_), None) => Err(bad(format!(
                    "has a test on {} whose value is longer than {MAX_TEST_VALUE_LEN} characters",
                    name()
                ))),
                _ => Err(bad(format!(
                    "has a test on {} that needs one value",
                    name()
                ))),
            }
        };
        let decimal = |v: &str| -> Result<Decimal, (&'static str, String)> {
            Decimal::parse(v).map_err(|_| {
                bad(format!(
                    "compares {} with '{v}', not a number written like -1234.5",
                    name()
                ))
            })
        };
        let option = |options: &[String], v: &str| -> Result<(), (&'static str, String)> {
            if options.iter().any(|o| o == v) {
                Ok(())
            } else {
                Err(bad(format!(
                    "tests {} for '{v}', which is not one of its options",
                    name()
                )))
            }
        };
        let number = |operator| -> Result<Condition, (&'static str, String)> {
            let v = one_value(t)?;
            Ok(Condition::Number {
                field: field.clone(),
                operator,
                value: decimal(&v)?,
            })
        };
        let unfit = || {
            Err(bad(format!(
                "has a test that does not fit {}, a {} field",
                name(),
                match &r.kind {
                    Kind::Checkbox => "checkbox",
                    Kind::Choice(_) if r.group => "radio group",
                    Kind::Choice(_) => "dropdown",
                    Kind::Text => "text",
                    Kind::Number => "number",
                    Kind::Attachment => "attachment",
                }
            )))
        };
        let c = match (t.test, &r.kind) {
            (TestKind::IsTicked | TestKind::IsNotTicked, Kind::Checkbox) => {
                no_value(t)?;
                let ticked = Condition::IsTicked {
                    field: field.clone(),
                };
                if t.test == TestKind::IsTicked {
                    ticked
                } else {
                    Condition::Not(Box::new(ticked))
                }
            }
            (TestKind::Is | TestKind::IsNot, Kind::Choice(_) | Kind::Text | Kind::Number) => {
                let is = match &r.kind {
                    Kind::Number => number(NumberComparison::Equal)?,
                    Kind::Choice(options) => {
                        let v = one_value(t)?;
                        option(options, &v)?;
                        Condition::Equals {
                            field: field.clone(),
                            value: v,
                        }
                    }
                    _ => Condition::Equals {
                        field: field.clone(),
                        value: one_value(t)?,
                    },
                };
                if t.test == TestKind::Is {
                    is
                } else {
                    Condition::Not(Box::new(is))
                }
            }
            (TestKind::IsOneOf, Kind::Choice(options)) => {
                let values = match (&t.value, &t.values) {
                    (None, Some(values))
                        if !values.is_empty() && values.len() <= MAX_TEST_VALUES =>
                    {
                        values.clone()
                    }
                    _ => {
                        return Err(bad(format!(
                            "has an 'is one of' test on {} that needs 1 to {MAX_TEST_VALUES} \
                             options",
                            name()
                        )))
                    }
                };
                for v in &values {
                    option(options, v)?;
                }
                Condition::IsOneOf { field, values }
            }
            (
                TestKind::IsFilledIn | TestKind::IsEmpty,
                Kind::Choice(_) | Kind::Text | Kind::Number | Kind::Attachment,
            ) => {
                no_value(t)?;
                if t.test == TestKind::IsFilledIn {
                    Condition::IsNotEmpty { field }
                } else {
                    Condition::IsEmpty { field }
                }
            }
            (TestKind::MoreThan, Kind::Number) => number(NumberComparison::Greater)?,
            (TestKind::AtLeast, Kind::Number) => number(NumberComparison::GreaterOrEqual)?,
            (TestKind::LessThan, Kind::Number) => number(NumberComparison::Less)?,
            (TestKind::AtMost, Kind::Number) => number(NumberComparison::LessOrEqual)?,
            _ => return unfit(),
        };
        out.push(c);
    }
    Ok(match spec.match_ {
        ConditionMatch::All => Condition::All(out),
        ConditionMatch::Any => Condition::Any(out),
    })
}

/// Checks the names, conditions and prefilled values of `fields` before they are prepared (and
/// again, by the verifier, on the prepared revision). `order_of` gives a signer's order.
/// `prefill_ok` checks a prefilled value against the field's own rules (the workflow's checks of
/// a signer's value), returning why it is refused.
pub fn check_form(
    fields: &[Field],
    order_of: impl Fn(&str) -> Option<u32>,
    signing_order: SigningOrder,
    prefill_ok: impl Fn(&Field, &str) -> Result<(), String>,
) -> Result<(), FieldRuleError> {
    check_names(fields)?;
    for f in fields {
        let fail = |code, message| FieldRuleError {
            field: f.id.clone(),
            code,
            message,
        };
        if let Some(spec) = &f.condition {
            if matches!(f.field_type, FieldType::Signature | FieldType::Initials) || f.signing_date
            {
                return Err(fail(
                    CODE_CONDITION_NOT_ALLOWED,
                    "has a condition, but signatures, initials and dates signed are always shown"
                        .into(),
                ));
            }
            compile(fields, spec).map_err(|(code, m)| fail(code, m))?;
            for t in &spec.tests {
                let r = reading(fields, &t.field).map_err(|(code, m)| fail(code, m))?;
                if r.members.iter().any(|m| m.id == f.id) {
                    return Err(fail(
                        CODE_LOOP,
                        format!("has a condition that reads {{{}}}, its own answer", t.field),
                    ));
                }
                let earlier = signing_order == SigningOrder::Sequential
                    && matches!((order_of(r.signer), order_of(&f.assigned_signer)),
                        (Some(a), Some(b)) if a < b);
                if r.signer != f.assigned_signer && !earlier {
                    return Err(fail(
                        CODE_LATER_RECIPIENT,
                        format!(
                            "has a condition that reads {{{}}}, which signer {} fills: a \
                             condition reads only fields of its own signer or of a signer who \
                             signs before",
                            t.field, r.signer
                        ),
                    ));
                }
            }
        }
        if f.field_type == FieldType::Radio {
            if let Some(other) = fields.iter().find(|o| {
                o.field_type == FieldType::Radio && o.group == f.group && o.condition != f.condition
            }) {
                return Err(fail(
                    CODE_CONDITION_NOT_ALLOWED,
                    format!(
                        "is a radio option whose condition differs from option {}'s: every \
                         option of a group shows or hides together",
                        other.id
                    ),
                ));
            }
        }
        if let Some(p) = &f.prefill {
            match f.field_type {
                FieldType::Text
                | FieldType::Multiline
                | FieldType::Number
                | FieldType::Checkbox
                | FieldType::Dropdown
                | FieldType::Radio => {}
                _ => {
                    return Err(fail(
                        CODE_PREFILL_NOT_ALLOWED,
                        "has a prefilled value, but only text, number, checkbox and choice fields \
                         take one"
                            .into(),
                    ))
                }
            }
            if f.field_type == FieldType::Radio {
                if p.value != "true" {
                    return Err(fail(
                        CODE_PREFILL_VALUE,
                        "is a radio option prefilled with something other than 'true': prefill \
                         the option to choose"
                            .into(),
                    ));
                }
                if let Some(other) = fields.iter().find(|o| {
                    o.id != f.id
                        && o.field_type == FieldType::Radio
                        && o.group == f.group
                        && o.prefill.is_some()
                }) {
                    return Err(fail(
                        CODE_PREFILL_VALUE,
                        format!(
                            "is prefilled, and so is option {} of the same radio group: prefill \
                             one option",
                            other.id
                        ),
                    ));
                }
            } else {
                prefill_ok(f, &p.value).map_err(|why| {
                    fail(
                        CODE_PREFILL_VALUE,
                        format!("has a prefilled value it would refuse: {why}"),
                    )
                })?;
            }
        }
    }
    check_loops(fields)
}

/// Names: well formed, not on radio options, and unique (letter case aside) among the fields that
/// are not signature, initials or date fields, and the radio group names.
fn check_names(fields: &[Field]) -> Result<(), FieldRuleError> {
    let mut taken: BTreeMap<String, &str> = BTreeMap::new();
    let groups: BTreeSet<String> = fields
        .iter()
        .filter(|f| f.field_type == FieldType::Radio)
        .filter_map(|f| f.group.as_deref())
        .map(str::to_lowercase)
        .collect();
    for f in fields {
        let Some(name) = &f.name else { continue };
        let fail = |message: String| FieldRuleError {
            field: f.id.clone(),
            code: CODE_FIELD_NAME,
            message,
        };
        if f.field_type == FieldType::Radio {
            return Err(fail(
                "is a radio option, which is named by its group: it takes no name".into(),
            ));
        }
        let length = name.chars().count();
        if length == 0 || length > MAX_NAME_LEN {
            return Err(fail(format!(
                "has a name of {length} characters: write 1 to {MAX_NAME_LEN}"
            )));
        }
        if name.trim() != name {
            return Err(fail("has a name that starts or ends with a space".into()));
        }
        if name.chars().any(|c| c.is_control() || c == '{' || c == '}') {
            return Err(fail(
                "has a name with a brace or a control character".into(),
            ));
        }
        if lenient(f) {
            continue;
        }
        let key = name.to_lowercase();
        if groups.contains(&key) {
            return Err(fail(format!(
                "is named '{name}', which is a radio group's name"
            )));
        }
        if let Some(other) = taken.insert(key, &f.id) {
            return Err(fail(format!("is named '{name}', and so is field {other}")));
        }
    }
    Ok(())
}

/// The fields `reference` stands for: the field, or the options of the radio group.
fn members<'a>(fields: &'a [Field], reference: &str) -> Vec<&'a str> {
    if let Some(f) = fields.iter().find(|f| f.id == reference) {
        return vec![f.id.as_str()];
    }
    fields
        .iter()
        .filter(|f| f.field_type == FieldType::Radio && f.group.as_deref() == Some(reference))
        .map(|f| f.id.as_str())
        .collect()
}

/// What each field's condition and formula read, by field id.
fn dependencies(fields: &[Field]) -> BTreeMap<&str, BTreeSet<&str>> {
    let mut deps: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for f in fields {
        let entry = deps.entry(f.id.as_str()).or_default();
        if let Some(spec) = &f.condition {
            for t in &spec.tests {
                entry.extend(members(fields, &t.field));
            }
        }
        if let Some(formula) = f
            .formula
            .as_ref()
            .and_then(|spec| Formula::parse(&spec.expr).ok())
        {
            for reference in formula.fields() {
                entry.extend(members(fields, reference));
            }
        }
    }
    deps
}

/// Fields in an order where each one comes after everything its condition and formula read,
/// and the fields left out because they are on a loop or read one.
fn order(fields: &[Field]) -> (Vec<&str>, Vec<&str>) {
    let deps = dependencies(fields);
    let mut waiting: BTreeMap<&str, usize> = deps.iter().map(|(id, d)| (*id, d.len())).collect();
    let mut readers: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (id, d) in &deps {
        for read in d {
            readers.entry(read).or_default().push(id);
        }
    }
    let mut ready: Vec<&str> = waiting
        .iter()
        .filter(|(_, n)| **n == 0)
        .map(|(id, _)| *id)
        .collect();
    let mut out = Vec::with_capacity(deps.len());
    while let Some(id) = ready.pop() {
        out.push(id);
        for reader in readers.get(id).into_iter().flatten() {
            if let Some(n) = waiting.get_mut(reader) {
                *n -= 1;
                if *n == 0 {
                    ready.push(reader);
                }
            }
        }
    }
    let done: BTreeSet<&str> = out.iter().copied().collect();
    let stuck = deps
        .keys()
        .copied()
        .filter(|id| !done.contains(id))
        .collect();
    (out, stuck)
}

/// No loop through conditions and formulas together (each kind alone is checked too, by its own
/// module: a loop of formulas only is reported as `formula_loop`).
fn check_loops(fields: &[Field]) -> Result<(), FieldRuleError> {
    if !fields.iter().any(|f| f.condition.is_some()) {
        return Ok(());
    }
    match order(fields) {
        (_, stuck) if stuck.is_empty() => Ok(()),
        (_, stuck) => {
            let first = fields
                .iter()
                .find(|f| f.condition.is_some() && stuck.contains(&f.id.as_str()))
                .or_else(|| fields.iter().find(|f| stuck.contains(&f.id.as_str())))
                .map(|f| f.id.clone())
                .unwrap_or_default();
            Err(FieldRuleError {
                field: first,
                code: CODE_LOOP,
                message: format!(
                    "is on a loop of conditions and formulas that read each other ({})",
                    stuck.join(", ")
                ),
            })
        }
    }
}

/// The fields hidden by their conditions, given each field's answer (`answer`, `None` for no
/// answer). Fields are evaluated after everything they read, so a test that reads a hidden field
/// sees no answer. A field on a loop (which preparation refuses) counts as shown.
pub fn hidden_fields(
    fields: &[Field],
    answer: &dyn Fn(&Field) -> Option<String>,
) -> BTreeSet<String> {
    let mut hidden = BTreeSet::new();
    if !fields.iter().any(|f| f.condition.is_some()) {
        return hidden;
    }
    let by_id: BTreeMap<&str, &Field> = fields.iter().map(|f| (f.id.as_str(), f)).collect();
    let (sequence, _on_a_loop) = order(fields);
    for id in sequence {
        let Some(f) = by_id.get(id) else { continue };
        let Some(spec) = &f.condition else { continue };
        let Ok(condition) = compile(fields, spec) else {
            continue;
        };
        let values: BTreeMap<String, String> = condition
            .fields()
            .into_iter()
            .filter_map(|reference| {
                value_of(fields, reference, answer, &hidden).map(|v| (reference.to_string(), v))
            })
            .collect();
        if !condition.evaluate(&values) {
            hidden.insert(f.id.clone());
        }
    }
    hidden
}

/// The answer a test reads for `reference`: the field's answer, or the caption of the selected
/// option of a radio group; none for a hidden field.
fn value_of(
    fields: &[Field],
    reference: &str,
    answer: &dyn Fn(&Field) -> Option<String>,
    hidden: &BTreeSet<String>,
) -> Option<String> {
    let Ok(r) = reading(fields, reference) else {
        return None;
    };
    if r.members.iter().any(|m| hidden.contains(&m.id)) {
        return None;
    }
    if r.group {
        return r
            .members
            .iter()
            .find(|o| answer(o).is_some_and(|v| v.eq_ignore_ascii_case("true")))
            .map(|o| caption(o));
    }
    answer(r.members[0])
}

/// The condition of `f` in English words, with fields by name (`"I have pets" is ticked`), for
/// the certificate and the report.
pub fn describe(fields: &[Field], spec: &FieldCondition) -> String {
    let parts: Vec<String> = spec
        .tests
        .iter()
        .map(|t| {
            let who = format!("\"{}\"", reference_name(fields, &t.field));
            let value = t.value.clone().unwrap_or_default();
            match t.test {
                TestKind::IsTicked => format!("{who} is ticked"),
                TestKind::IsNotTicked => format!("{who} is not ticked"),
                TestKind::Is => format!("{who} is {value}"),
                TestKind::IsNot => format!("{who} is not {value}"),
                TestKind::IsOneOf => {
                    let values = t.values.clone().unwrap_or_default();
                    match values.split_last() {
                        Some((last, rest)) if !rest.is_empty() => {
                            format!("{who} is {} or {last}", rest.join(", "))
                        }
                        _ => format!("{who} is {}", values.join("")),
                    }
                }
                TestKind::IsFilledIn => format!("{who} is filled in"),
                TestKind::IsEmpty => format!("{who} is empty"),
                TestKind::MoreThan => format!("{who} is more than {value}"),
                TestKind::AtLeast => format!("{who} is at least {value}"),
                TestKind::LessThan => format!("{who} is less than {value}"),
                TestKind::AtMost => format!("{who} is at most {value}"),
            }
        })
        .collect();
    parts.join(match spec.match_ {
        ConditionMatch::All => " and ",
        ConditionMatch::Any => " or ",
    })
}

/// How people call a field: its name, else its label, else its id.
pub fn display_name(f: &Field) -> String {
    f.name
        .clone()
        .or_else(|| {
            f.label
                .clone()
                .filter(|l| !l.trim().is_empty() && f.field_type != FieldType::Radio)
        })
        .or_else(|| f.group.clone())
        .unwrap_or_else(|| f.id.clone())
}

/// How people call what a test reads: a field's [`display_name`], or a radio group's name.
fn reference_name(fields: &[Field], reference: &str) -> String {
    match fields.iter().find(|f| f.id == reference) {
        Some(f) => display_name(f),
        None => reference.to_string(),
    }
}

/// The fields a signer's answers hide, and the formula values computed with them, for a page's
/// live display ([`field_visibility`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Visibility {
    /// The ids of the hidden fields.
    pub hidden: BTreeSet<String>,
    /// Every formula field without a stored value that is shown, computed with hidden fields
    /// empty, as the envelope stores it.
    pub formulas: BTreeMap<String, String>,
}

/// The value `f` counts with while a signer fills in their fields: a locked prefilled value, else
/// the signer's entry in `given`, else an editable prefilled value, else the stored one.
pub(crate) fn live_answer(f: &Field, given: &BTreeMap<String, String>) -> Option<String> {
    match &f.prefill {
        Some(p) if !p.signer_can_change => return Some(p.value.clone()),
        _ => {}
    }
    given
        .get(&f.id)
        .cloned()
        .or_else(|| f.prefill.as_ref().map(|p| p.value.clone()))
        .or_else(|| f.value.clone())
}

/// Which fields are hidden while a signer fills in their fields, with the rules the engine applies
/// at signing and the verifier afterwards, so the fields a page shows are the ones that will be
/// sealed. `fields` are the envelope's (earlier signers' values in them); `given` the signer's
/// current entries by field id, as the envelope stores them. A locked prefilled field counts with
/// the sender's value; an editable one with it unless `given` has an entry. Formula fields
/// without a stored value are computed with hidden fields empty.
pub fn field_visibility(
    fields: &[Field],
    given: &BTreeMap<String, String>,
) -> Result<Visibility, crate::formula::FormulaFieldError> {
    let answer = |f: &Field| live_answer(f, given);
    let mut formulas: BTreeMap<String, String> = BTreeMap::new();
    let mut previous: Option<BTreeSet<String>> = None;
    for _ in 0..fields.len() + 2 {
        let hidden = hidden_fields(fields, &|f: &Field| {
            if f.field_type == FieldType::Formula && f.value.is_none() {
                formulas.get(&f.id).cloned()
            } else {
                answer(f)
            }
        });
        if previous.as_ref() == Some(&hidden) {
            return Ok(Visibility { hidden, formulas });
        }
        let entries: BTreeMap<String, String> = fields
            .iter()
            .filter(|f| f.field_type != FieldType::Formula)
            .map(|f| {
                let v = if hidden.contains(&f.id) {
                    String::new()
                } else {
                    answer(f).unwrap_or_default()
                };
                (f.id.clone(), v)
            })
            .chain(
                fields
                    .iter()
                    .filter(|f| f.field_type == FieldType::Formula && hidden.contains(&f.id))
                    .map(|f| (f.id.clone(), String::new())),
            )
            .collect();
        formulas = crate::formula::compute_formula_fields(fields, &entries, |f| {
            f.value.is_none() && !hidden.contains(&f.id)
        })?;
        previous = Some(hidden);
    }
    // Conditions and formulas over a loop, which preparation refuses: what the last round found.
    Ok(Visibility {
        hidden: previous.unwrap_or_default(),
        formulas,
    })
}

/// What the verifier found about a document's smart fields, for hosts that say it in words
/// ([`crate::workflow::VerificationReport::form`]): the fields of signed revisions that their
/// conditions hid (and which are empty), and the values the preparer filled in.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FormSummary {
    pub hidden: Vec<HiddenField>,
    pub prefilled: Vec<PrefilledField>,
}

/// A field a signer's answers hid.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HiddenField {
    pub field: String,
    /// How people call it ([`display_name`]).
    pub name: String,
    pub signer: String,
    /// Its condition in English words ([`describe`]).
    pub rule: String,
}

/// A field whose value the preparer filled in.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrefilledField {
    pub field: String,
    pub name: String,
    pub signer: String,
    pub signer_can_change: bool,
    /// The signer changed the preparer's value (which they were allowed to).
    pub changed: bool,
    /// The preparer's value, as drawn.
    pub sender_value: String,
    /// The value sealed in the signer's revision, as drawn (empty when the field was hidden).
    pub value: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Rect;

    fn field(id: &str, signer: &str, t: FieldType) -> Field {
        Field {
            id: id.into(),
            field_type: t,
            page: 0,
            rect: Rect {
                x: 10.0,
                y: 10.0,
                w: 100.0,
                h: 20.0,
            },
            assigned_signer: signer.into(),
            required: false,
            value: None,
            label: Some(id.into()),
            group: None,
            options: None,
            date_format: None,
            signing_date: false,
            number_format: None,
            value_format: None,
            length: None,
            check_message: None,
            formula: None,
            name: None,
            condition: None,
            prefill: None,
            payment: None,
        }
    }

    fn test(field: &str, test: TestKind) -> ConditionTest {
        ConditionTest {
            field: field.into(),
            test,
            value: None,
            values: None,
        }
    }

    fn when(match_: ConditionMatch, tests: Vec<ConditionTest>) -> Option<FieldCondition> {
        Some(FieldCondition { match_, tests })
    }

    fn order_of(id: &str) -> Option<u32> {
        match id {
            "s1" => Some(1),
            "s2" => Some(2),
            _ => None,
        }
    }

    fn check(fields: &[Field]) -> Result<(), FieldRuleError> {
        check_form(fields, order_of, SigningOrder::Sequential, |_, _| Ok(()))
    }

    fn lease() -> Vec<Field> {
        let pets = field("pets", "s1", FieldType::Checkbox);
        let details = Field {
            name: Some("Pet details".into()),
            condition: when(ConditionMatch::All, vec![test("pets", TestKind::IsTicked)]),
            ..field("details", "s1", FieldType::Multiline)
        };
        let parking = Field {
            options: Some(vec!["None".into(), "Covered".into(), "Uncovered".into()]),
            ..field("parking", "s1", FieldType::Dropdown)
        };
        let plate = Field {
            condition: when(
                ConditionMatch::All,
                vec![ConditionTest {
                    values: Some(vec!["Covered".into(), "Uncovered".into()]),
                    ..test("parking", TestKind::IsOneOf)
                }],
            ),
            ..field("plate", "s1", FieldType::Text)
        };
        vec![pets, details, parking, plate]
    }

    fn answers(fields: &[Field], given: &[(&str, &str)]) -> BTreeSet<String> {
        let given: BTreeMap<String, String> = given
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        hidden_fields(fields, &|f: &Field| given.get(&f.id).cloned())
    }

    #[test]
    fn hides_and_shows_by_the_answers() {
        let fields = lease();
        assert!(check(&fields).is_ok());
        let hidden = answers(&fields, &[("pets", "false"), ("parking", "None")]);
        assert_eq!(hidden, ["details", "plate"].map(String::from).into());
        let hidden = answers(&fields, &[("pets", "true"), ("parking", "Covered")]);
        assert!(hidden.is_empty());
        // No answer: not ticked, not one of the options.
        let hidden = answers(&fields, &[]);
        assert_eq!(hidden.len(), 2);
    }

    #[test]
    fn a_hidden_field_reads_as_no_answer() {
        let mut fields = lease();
        // "notes" shows when the pet details are filled in; the details are hidden when "pets"
        // is not ticked, whatever they hold.
        fields.push(Field {
            condition: when(
                ConditionMatch::All,
                vec![test("details", TestKind::IsFilledIn)],
            ),
            ..field("notes", "s1", FieldType::Text)
        });
        assert!(check(&fields).is_ok());
        let hidden = answers(&fields, &[("pets", "false"), ("details", "a dog")]);
        assert!(hidden.contains("details") && hidden.contains("notes"));
        let hidden = answers(&fields, &[("pets", "true"), ("details", "a dog")]);
        assert!(!hidden.contains("notes"));
    }

    #[test]
    fn numbers_compare_as_decimals_and_is_not_holds_without_an_answer() {
        let rent = Field {
            number_format: Some(Default::default()),
            ..field("rent", "s1", FieldType::Number)
        };
        let deposit = Field {
            condition: when(
                ConditionMatch::Any,
                vec![
                    ConditionTest {
                        value: Some("1000".into()),
                        ..test("rent", TestKind::MoreThan)
                    },
                    ConditionTest {
                        value: Some("500.0".into()),
                        ..test("rent", TestKind::Is)
                    },
                ],
            ),
            ..field("deposit", "s1", FieldType::Text)
        };
        let other = Field {
            condition: when(
                ConditionMatch::All,
                vec![ConditionTest {
                    value: Some("500".into()),
                    ..test("rent", TestKind::IsNot)
                }],
            ),
            ..field("other", "s1", FieldType::Text)
        };
        let fields = vec![rent, deposit, other];
        assert!(check(&fields).is_ok());
        assert!(answers(&fields, &[("rent", "1500.00")]).is_empty());
        assert_eq!(
            answers(&fields, &[("rent", "500.00")]),
            BTreeSet::from(["other".to_string()])
        );
        assert_eq!(
            answers(&fields, &[("rent", "800")]),
            BTreeSet::from(["deposit".to_string()])
        );
        assert_eq!(
            answers(&fields, &[]),
            BTreeSet::from(["deposit".to_string()])
        );
    }

    #[test]
    fn radio_groups_are_read_by_name() {
        let a = Field {
            group: Some("Plan".into()),
            label: Some("Basic".into()),
            ..field("plan-a", "s1", FieldType::Radio)
        };
        let b = Field {
            group: Some("Plan".into()),
            label: Some("Pro".into()),
            ..field("plan-b", "s1", FieldType::Radio)
        };
        let seats = Field {
            condition: when(
                ConditionMatch::All,
                vec![ConditionTest {
                    value: Some("Pro".into()),
                    ..test("Plan", TestKind::Is)
                }],
            ),
            ..field("seats", "s1", FieldType::Text)
        };
        let fields = vec![a, b, seats];
        assert!(check(&fields).is_ok());
        assert!(answers(&fields, &[("plan-a", "false"), ("plan-b", "true")]).is_empty());
        assert_eq!(answers(&fields, &[("plan-a", "true")]).len(), 1);
        // One option by its id is refused.
        let mut wrong = fields.clone();
        wrong[2].condition = when(
            ConditionMatch::All,
            vec![test("plan-a", TestKind::IsFilledIn)],
        );
        assert_eq!(check(&wrong).unwrap_err().code, CODE_CONDITION_TEST);
    }

    #[test]
    fn refuses_tests_that_do_not_fit() {
        let base = lease();
        let cases: Vec<(ConditionTest, &str)> = vec![
            (test("pets", TestKind::IsFilledIn), CODE_CONDITION_TEST),
            (test("details", TestKind::IsTicked), CODE_CONDITION_TEST),
            (
                ConditionTest {
                    value: Some("Garage".into()),
                    ..test("parking", TestKind::Is)
                },
                CODE_CONDITION_TEST,
            ),
            (
                ConditionTest {
                    values: Some(vec![]),
                    ..test("parking", TestKind::IsOneOf)
                },
                CODE_CONDITION_TEST,
            ),
            (
                test("nowhere", TestKind::IsEmpty),
                "condition_unknown_field",
            ),
            (test("plate", TestKind::IsEmpty), CODE_LOOP),
        ];
        for (t, code) in cases {
            let mut fields = base.clone();
            fields[3].condition = when(ConditionMatch::All, vec![t.clone()]);
            assert_eq!(check(&fields).unwrap_err().code, code, "{t:?}");
        }
    }

    #[test]
    fn refuses_later_signers_loops_and_hidden_signatures() {
        let mut fields = lease();
        fields[0].assigned_signer = "s2".into();
        assert_eq!(check(&fields).unwrap_err().code, CODE_LATER_RECIPIENT);
        // Under parallel signing, an earlier order is no help.
        let mut fields = lease();
        fields[1].assigned_signer = "s2".into();
        assert!(check(&fields).is_ok());
        assert_eq!(
            check_form(&fields, order_of, SigningOrder::Parallel, |_, _| Ok(()))
                .unwrap_err()
                .code,
            CODE_LATER_RECIPIENT
        );
        // A loop through two conditions.
        let mut fields = lease();
        fields[2].condition = when(ConditionMatch::All, vec![test("plate", TestKind::IsEmpty)]);
        assert_eq!(check(&fields).unwrap_err().code, CODE_LOOP);
        // A signature cannot be hidden.
        let mut fields = lease();
        fields.push(Field {
            condition: when(ConditionMatch::All, vec![test("pets", TestKind::IsTicked)]),
            ..field("sig", "s1", FieldType::Signature)
        });
        assert_eq!(check(&fields).unwrap_err().code, CODE_CONDITION_NOT_ALLOWED);
    }

    #[test]
    fn a_loop_through_a_formula_is_refused() {
        let total = Field {
            formula: Some(crate::formula::FormulaSpec {
                expr: "{extra} + 1".into(),
                map: BTreeMap::new(),
            }),
            number_format: Some(Default::default()),
            ..field("total", "s1", FieldType::Formula)
        };
        let extra = Field {
            number_format: Some(Default::default()),
            condition: when(
                ConditionMatch::All,
                vec![ConditionTest {
                    value: Some("3".into()),
                    ..test("total", TestKind::MoreThan)
                }],
            ),
            ..field("extra", "s1", FieldType::Number)
        };
        assert_eq!(check(&[total, extra]).unwrap_err().code, CODE_LOOP);
    }

    #[test]
    fn names_are_checked() {
        let named = |id: &str, t: FieldType, name: &str| Field {
            name: Some(name.into()),
            ..field(id, "s1", t)
        };
        assert!(check(&[
            named("a", FieldType::Text, "Rent"),
            named("b", FieldType::Text, "Deposit"),
            named("c", FieldType::Date, "Date"),
            named("d", FieldType::Date, "date"),
        ])
        .is_ok());
        for fields in [
            vec![
                named("a", FieldType::Text, "Rent"),
                named("b", FieldType::Number, "rent"),
            ],
            vec![named("a", FieldType::Text, " Rent")],
            vec![named("a", FieldType::Text, "")],
            vec![named("a", FieldType::Text, "{Rent}")],
            vec![named("a", FieldType::Text, &"x".repeat(61))],
            vec![Field {
                group: Some("G".into()),
                ..named("a", FieldType::Radio, "Plan")
            }],
        ] {
            assert_eq!(check(&fields).unwrap_err().code, CODE_FIELD_NAME);
        }
    }

    #[test]
    fn prefills_are_checked() {
        let p = |v: &str| {
            Some(Prefill {
                value: v.into(),
                signer_can_change: false,
            })
        };
        let rent = Field {
            prefill: p("1850.00"),
            ..field("rent", "s1", FieldType::Number)
        };
        assert!(check(std::slice::from_ref(&rent)).is_ok());
        let refused = check_form(&[rent], order_of, SigningOrder::Sequential, |_, _| {
            Err("no".into())
        });
        assert_eq!(refused.unwrap_err().code, CODE_PREFILL_VALUE);
        let sig = Field {
            prefill: p("x"),
            ..field("sig", "s1", FieldType::Signature)
        };
        assert_eq!(check(&[sig]).unwrap_err().code, CODE_PREFILL_NOT_ALLOWED);
        let radio = |id: &str, v: &str| Field {
            group: Some("G".into()),
            prefill: p(v),
            ..field(id, "s1", FieldType::Radio)
        };
        assert_eq!(
            check(&[radio("a", "true"), radio("b", "true")])
                .unwrap_err()
                .code,
            CODE_PREFILL_VALUE
        );
        assert_eq!(
            check(&[radio("a", "false")]).unwrap_err().code,
            CODE_PREFILL_VALUE
        );
    }

    #[test]
    fn describes_conditions_in_words() {
        let fields = lease();
        assert_eq!(
            describe(&fields, fields[1].condition.as_ref().unwrap()),
            "\"pets\" is ticked"
        );
        assert_eq!(
            describe(&fields, fields[3].condition.as_ref().unwrap()),
            "\"parking\" is Covered or Uncovered"
        );
    }

    #[test]
    fn json_shape() {
        let json = r#"{"match":"any","tests":[{"field":"a","test":"is_one_of","values":["x"]},
            {"field":"b","test":"more_than","value":"2"}]}"#;
        let c: FieldCondition = serde_json::from_str(json).unwrap();
        assert_eq!(c.match_, ConditionMatch::Any);
        assert_eq!(c.tests[1].test, TestKind::MoreThan);
        assert!(
            serde_json::from_str::<FieldCondition>(r#"{"match":"all","tests":[],"extra":1}"#)
                .is_err()
        );
        let p: Prefill = serde_json::from_str(r#"{"value":"1"}"#).unwrap();
        assert!(!p.signer_can_change);
    }
}
