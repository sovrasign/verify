//! Conditional field rules and their preparation-time checks.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::decimal::Decimal;

/// The numeric comparison made by a [`Condition::Number`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumberComparison {
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
    Equal,
}

/// A rule that decides whether a field is shown.
///
/// Text conditions compare stored values exactly. A missing map entry is empty for
/// [`Condition::IsEmpty`], but does not equal a value supplied to [`Condition::Equals`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    /// A checkbox or radio field whose stored value is `true`.
    IsTicked { field: String },
    /// A field with exactly this stored value.
    Equals { field: String, value: String },
    /// A field whose stored value is one of `values`.
    IsOneOf { field: String, values: Vec<String> },
    /// A field with no stored value.
    IsEmpty { field: String },
    /// A field with a stored value.
    IsNotEmpty { field: String },
    /// An exact decimal comparison. Invalid or missing field values are not equal.
    Number {
        field: String,
        operator: NumberComparison,
        value: Decimal,
    },
    /// Every condition holds.
    All(Vec<Condition>),
    /// At least one condition holds.
    Any(Vec<Condition>),
    /// The condition does not hold (envelope schema 16: "is not ticked", "is not").
    Not(Box<Condition>),
}

impl Condition {
    /// Evaluates the condition over stored field values.
    pub fn evaluate(&self, values: &BTreeMap<String, String>) -> bool {
        self.evaluate_with(|field| values.get(field).map(String::as_str))
    }

    /// Evaluates the condition with `value_of`, which returns `None` for a field with no value.
    pub fn evaluate_with<'a>(&self, value_of: impl Fn(&str) -> Option<&'a str>) -> bool {
        self.evaluate_lookup(&value_of)
    }

    fn evaluate_lookup<'a>(&self, value_of: &impl Fn(&str) -> Option<&'a str>) -> bool {
        match self {
            Condition::IsTicked { field } => {
                value_of(field).is_some_and(|v| v.eq_ignore_ascii_case("true"))
            }
            Condition::Equals { field, value } => value_of(field) == Some(value.as_str()),
            Condition::IsOneOf { field, values } => value_of(field)
                .is_some_and(|value| values.iter().any(|candidate| candidate == value)),
            Condition::IsEmpty { field } => value_of(field).is_none_or(str::is_empty),
            Condition::IsNotEmpty { field } => value_of(field).is_some_and(|v| !v.is_empty()),
            Condition::Number {
                field,
                operator,
                value,
            } => {
                let Some(actual) = value_of(field).and_then(|v| Decimal::parse(v).ok()) else {
                    return false;
                };
                match operator {
                    NumberComparison::Less => actual < *value,
                    NumberComparison::LessOrEqual => actual <= *value,
                    NumberComparison::Greater => actual > *value,
                    NumberComparison::GreaterOrEqual => actual >= *value,
                    NumberComparison::Equal => actual == *value,
                }
            }
            Condition::All(conditions) => conditions
                .iter()
                .all(|condition| condition.evaluate_lookup(value_of)),
            Condition::Any(conditions) => conditions
                .iter()
                .any(|condition| condition.evaluate_lookup(value_of)),
            Condition::Not(condition) => !condition.evaluate_lookup(value_of),
        }
    }

    /// The field ids this condition reads, once each in first-reference order.
    pub fn fields(&self) -> Vec<&str> {
        let mut fields = Vec::new();
        let mut seen = BTreeSet::new();
        self.collect_fields(&mut fields, &mut seen);
        fields
    }

    fn collect_fields<'a>(&'a self, fields: &mut Vec<&'a str>, seen: &mut BTreeSet<&'a str>) {
        let field = match self {
            Condition::IsTicked { field }
            | Condition::Equals { field, .. }
            | Condition::IsOneOf { field, .. }
            | Condition::IsEmpty { field }
            | Condition::IsNotEmpty { field }
            | Condition::Number { field, .. } => Some(field.as_str()),
            Condition::All(conditions) | Condition::Any(conditions) => {
                for condition in conditions {
                    condition.collect_fields(fields, seen);
                }
                None
            }
            Condition::Not(condition) => {
                condition.collect_fields(fields, seen);
                None
            }
        };
        if let Some(field) = field {
            if seen.insert(field) {
                fields.push(field);
            }
        }
    }
}

/// A field and its optional visibility condition, as checked when it is built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionField {
    pub id: String,
    pub recipient: String,
    pub condition: Option<Condition>,
}

/// Code: a condition reads an unknown field.
pub const CODE_UNKNOWN_FIELD: &str = "condition_unknown_field";
/// Code: a field reads itself, directly or through another conditioned field.
pub const CODE_LOOP: &str = "condition_loop";
/// Code: a condition reads a field filled by a later recipient.
pub const CODE_LATER_RECIPIENT: &str = "condition_later_recipient";

/// Why a conditional field cannot be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionFieldError {
    pub field: String,
    pub code: &'static str,
    pub message: String,
}

impl fmt::Display for ConditionFieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "conditional field {} {}", self.field, self.message)
    }
}

impl std::error::Error for ConditionFieldError {}

/// Checks all field conditions before the fields are built.
///
/// `recipient_order` gives a recipient's position in the workflow, where a lower number is
/// earlier. A condition may read fields from its own recipient or an earlier recipient, never a
/// later one. References between conditioned fields must not form a loop.
pub fn check_conditions(
    fields: &[ConditionField],
    recipient_order: impl Fn(&str) -> Option<u32>,
) -> Result<(), ConditionFieldError> {
    let by_id: BTreeMap<&str, &ConditionField> = fields
        .iter()
        .map(|field| (field.id.as_str(), field))
        .collect();

    for field in fields {
        let Some(condition) = &field.condition else {
            continue;
        };
        let fail = |code, message| ConditionFieldError {
            field: field.id.clone(),
            code,
            message,
        };
        for reference in condition.fields() {
            let Some(read) = by_id.get(reference).copied() else {
                return Err(fail(
                    CODE_UNKNOWN_FIELD,
                    format!("reads {{{reference}}}, which is not a field"),
                ));
            };
            let earlier = matches!(
                (recipient_order(&read.recipient), recipient_order(&field.recipient)),
                (Some(read_order), Some(field_order)) if read_order < field_order
            );
            if read.recipient != field.recipient && !earlier {
                return Err(fail(
                    CODE_LATER_RECIPIENT,
                    format!(
                        "reads {{{reference}}}, which recipient {} fills: a condition reads only \
                         fields of its own recipient or an earlier one",
                        read.recipient
                    ),
                ));
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mark {
        Visiting,
        Done,
    }

    fn visit(
        id: &str,
        by_id: &BTreeMap<&str, &ConditionField>,
        marks: &mut BTreeMap<String, Mark>,
        path: &mut Vec<String>,
    ) -> Result<(), ConditionFieldError> {
        match marks.get(id) {
            Some(Mark::Done) => return Ok(()),
            Some(Mark::Visiting) => {
                let start = path.iter().position(|field| field == id).unwrap_or(0);
                let mut cycle = path[start..].to_vec();
                cycle.push(id.to_string());
                return Err(ConditionFieldError {
                    field: id.to_string(),
                    code: CODE_LOOP,
                    message: format!("has a condition loop: {}", cycle.join(" → ")),
                });
            }
            None => {}
        }
        marks.insert(id.to_string(), Mark::Visiting);
        path.push(id.to_string());
        if let Some(condition) = by_id[id].condition.as_ref() {
            for reference in condition.fields() {
                if by_id
                    .get(reference)
                    .is_some_and(|field| field.condition.is_some())
                {
                    visit(reference, by_id, marks, path)?;
                }
            }
        }
        path.pop();
        marks.insert(id.to_string(), Mark::Done);
        Ok(())
    }

    let mut marks = BTreeMap::new();
    for field in fields {
        if field.condition.is_some() {
            visit(&field.id, &by_id, &mut marks, &mut Vec::new())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decimal(text: &str) -> Decimal {
        Decimal::parse(text).unwrap()
    }

    fn values(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(field, value)| ((*field).to_string(), (*value).to_string()))
            .collect()
    }

    #[test]
    fn value_operators_are_true_and_false() {
        let given = values(&[
            ("tick", "true"),
            ("plain", "yes"),
            ("choice", "blue"),
            ("empty", ""),
        ]);
        assert!(Condition::IsTicked {
            field: "tick".into()
        }
        .evaluate(&given));
        assert!(!Condition::IsTicked {
            field: "plain".into()
        }
        .evaluate(&given));
        assert!(Condition::Equals {
            field: "plain".into(),
            value: "yes".into(),
        }
        .evaluate(&given));
        assert!(!Condition::Equals {
            field: "plain".into(),
            value: "no".into(),
        }
        .evaluate(&given));
        assert!(Condition::IsOneOf {
            field: "choice".into(),
            values: vec!["red".into(), "blue".into()],
        }
        .evaluate(&given));
        assert!(!Condition::IsOneOf {
            field: "choice".into(),
            values: vec!["red".into(), "green".into()],
        }
        .evaluate(&given));
        assert!(Condition::IsEmpty {
            field: "empty".into()
        }
        .evaluate(&given));
        assert!(Condition::IsEmpty {
            field: "missing".into()
        }
        .evaluate(&given));
        assert!(!Condition::IsNotEmpty {
            field: "empty".into()
        }
        .evaluate(&given));
        assert!(Condition::IsNotEmpty {
            field: "plain".into()
        }
        .evaluate(&given));
    }

    #[test]
    fn all_number_operators_use_exact_decimals() {
        let given = values(&[("actual", "1.50"), ("invalid", "not a number")]);
        for (operator, value, expected) in [
            (NumberComparison::Less, "2", true),
            (NumberComparison::Less, "1", false),
            (NumberComparison::LessOrEqual, "1.5", true),
            (NumberComparison::LessOrEqual, "1.49", false),
            (NumberComparison::Greater, "1", true),
            (NumberComparison::Greater, "2", false),
            (NumberComparison::GreaterOrEqual, "1.5", true),
            (NumberComparison::GreaterOrEqual, "1.51", false),
            (NumberComparison::Equal, "1.5", true),
            (NumberComparison::Equal, "1.51", false),
        ] {
            assert_eq!(
                Condition::Number {
                    field: "actual".into(),
                    operator,
                    value: decimal(value),
                }
                .evaluate(&given),
                expected
            );
        }
        assert!(!Condition::Number {
            field: "invalid".into(),
            operator: NumberComparison::Equal,
            value: decimal("0"),
        }
        .evaluate(&given));
    }

    #[test]
    fn all_and_any_groups_nest() {
        let given = values(&[("enabled", "true"), ("country", "FR"), ("age", "18")]);
        let condition = Condition::All(vec![
            Condition::IsTicked {
                field: "enabled".into(),
            },
            Condition::Any(vec![
                Condition::Equals {
                    field: "country".into(),
                    value: "GB".into(),
                },
                Condition::Number {
                    field: "age".into(),
                    operator: NumberComparison::GreaterOrEqual,
                    value: decimal("18"),
                },
            ]),
        ]);
        assert!(condition.evaluate(&given));
        assert!(!Condition::All(vec![
            condition,
            Condition::IsEmpty {
                field: "enabled".into()
            }
        ])
        .evaluate(&given));
    }

    fn field(id: &str, recipient: &str, condition: Option<Condition>) -> ConditionField {
        ConditionField {
            id: id.into(),
            recipient: recipient.into(),
            condition,
        }
    }

    fn order(recipient: &str) -> Option<u32> {
        match recipient {
            "first" => Some(1),
            "second" => Some(2),
            "third" => Some(3),
            _ => None,
        }
    }

    #[test]
    fn rejects_direct_and_indirect_condition_loops() {
        let direct = vec![field(
            "a",
            "first",
            Some(Condition::IsTicked { field: "a".into() }),
        )];
        assert_eq!(
            check_conditions(&direct, order).unwrap_err().code,
            CODE_LOOP
        );

        let indirect = vec![
            field(
                "a",
                "first",
                Some(Condition::IsTicked { field: "b".into() }),
            ),
            field(
                "b",
                "first",
                Some(Condition::IsTicked { field: "c".into() }),
            ),
            field(
                "c",
                "first",
                Some(Condition::IsTicked { field: "a".into() }),
            ),
        ];
        assert_eq!(
            check_conditions(&indirect, order).unwrap_err().code,
            CODE_LOOP
        );
    }

    #[test]
    fn rejects_later_recipient_reads() {
        let fields = vec![
            field(
                "early",
                "first",
                Some(Condition::IsTicked {
                    field: "late".into(),
                }),
            ),
            field("late", "second", None),
        ];
        let error = check_conditions(&fields, order).unwrap_err();
        assert_eq!(error.code, CODE_LATER_RECIPIENT);
        assert_eq!(error.field, "early");
    }

    #[test]
    fn accepts_a_same_recipient_chain_and_earlier_fields() {
        let fields = vec![
            field("control", "first", None),
            field(
                "a",
                "second",
                Some(Condition::IsTicked { field: "b".into() }),
            ),
            field(
                "b",
                "second",
                Some(Condition::IsTicked {
                    field: "control".into(),
                }),
            ),
        ];
        assert_eq!(check_conditions(&fields, order), Ok(()));
    }

    #[test]
    fn rejects_unknown_fields() {
        let fields = vec![field(
            "a",
            "first",
            Some(Condition::IsTicked {
                field: "missing".into(),
            }),
        )];
        assert_eq!(
            check_conditions(&fields, order).unwrap_err().code,
            CODE_UNKNOWN_FIELD
        );
    }
}
