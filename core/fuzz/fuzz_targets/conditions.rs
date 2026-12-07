//! Bounded condition trees, value lookups and field dependency checks.
#![no_main]
use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use signpdf_core::{
    conditions::{
        check_conditions, Condition, ConditionField, NumberComparison, CODE_LATER_RECIPIENT,
        CODE_LOOP, CODE_UNKNOWN_FIELD,
    },
    decimal::Decimal,
};

struct Decoder<'a> {
    bytes: &'a [u8],
    nodes: usize,
}

impl Decoder<'_> {
    fn byte(&mut self) -> u8 {
        let Some((&byte, rest)) = self.bytes.split_first() else {
            return 0;
        };
        self.bytes = rest;
        byte
    }

    fn text(&mut self) -> String {
        let length = (self.byte() as usize % 33).min(self.bytes.len());
        let (text, rest) = self.bytes.split_at(length);
        self.bytes = rest;
        String::from_utf8_lossy(text).into_owned()
    }

    fn condition(&mut self, depth: usize) -> Condition {
        if depth == 8 || self.nodes == 0 {
            return Condition::All(Vec::new());
        }
        self.nodes -= 1;
        let tag = self.byte() % 8;
        let field = ["a", "b", "c", "missing"][self.byte() as usize % 4].to_owned();
        match tag {
            0 => Condition::IsTicked { field },
            1 => Condition::Equals {
                field,
                value: self.text(),
            },
            2 => {
                let count = self.byte() % 4;
                Condition::IsOneOf {
                    field,
                    values: (0..count).map(|_| self.text()).collect(),
                }
            }
            3 => Condition::IsEmpty { field },
            4 => Condition::IsNotEmpty { field },
            5 => {
                let operator = [
                    NumberComparison::Less,
                    NumberComparison::LessOrEqual,
                    NumberComparison::Greater,
                    NumberComparison::GreaterOrEqual,
                    NumberComparison::Equal,
                ][self.byte() as usize % 5];
                let value = Decimal::parse(&self.text()).unwrap_or(Decimal::ZERO);
                Condition::Number {
                    field,
                    operator,
                    value,
                }
            }
            _ => {
                let count = self.byte() % 4;
                let children = (0..count).map(|_| self.condition(depth + 1)).collect();
                if tag == 6 {
                    Condition::All(children)
                } else {
                    Condition::Any(children)
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut decoder = Decoder {
        bytes: data,
        nodes: 64,
    };
    let fields: Vec<_> = ["a", "b", "c"]
        .into_iter()
        .map(|id| ConditionField {
            id: id.to_owned(),
            recipient: ["r0", "r1"][decoder.byte() as usize % 2].to_owned(),
            condition: Some(decoder.condition(0)),
        })
        .collect();
    let values: BTreeMap<_, _> = ["a", "b", "c"]
        .into_iter()
        .filter_map(|id| (decoder.byte() % 2 == 0).then(|| (id.to_owned(), decoder.text())))
        .collect();
    for field in &fields {
        if let Some(condition) = &field.condition {
            let _ = condition.evaluate(&values);
        }
    }
    if let Err(error) = check_conditions(&fields, |id| match id {
        "r0" => Some(0),
        "r1" => Some(1),
        _ => None,
    }) {
        assert!(matches!(
            error.code,
            CODE_UNKNOWN_FIELD | CODE_LOOP | CODE_LATER_RECIPIENT
        ));
    }
    for (reference, code) in [("a", CODE_LOOP), ("missing", CODE_UNKNOWN_FIELD)] {
        let invalid = [ConditionField {
            id: fields[0].id.clone(),
            recipient: fields[0].recipient.clone(),
            condition: Some(Condition::IsEmpty {
                field: reference.to_owned(),
            }),
        }];
        assert!(matches!(
            check_conditions(&invalid, |_| Some(0)),
            Err(error) if error.code == code
        ));
    }
});
