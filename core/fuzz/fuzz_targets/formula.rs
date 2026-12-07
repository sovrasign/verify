//! Formula parsing, evaluation and dependency graphs over arbitrary UTF-8.
#![no_main]
use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use signpdf_core::{
    decimal::Decimal,
    formula::{evaluation_order, inputs, Formula, FormulaError},
};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // Up to three formula lines, then up to four id=value lines.
    let mut lines = text.split('\n');
    let formulas: BTreeMap<String, Formula> = ["a", "b", "c"]
        .into_iter()
        .zip(lines.by_ref().take(3))
        .filter_map(|(id, source)| Formula::parse(source).ok().map(|f| (id.to_owned(), f)))
        .collect();
    let values: BTreeMap<String, Decimal> = lines
        .take(4)
        .filter_map(|line| {
            let (id, value) = line.split_once('=')?;
            if id.len() > 64 {
                return None;
            }
            Decimal::parse(value).ok().map(|n| (id.to_owned(), n))
        })
        .collect();
    for formula in formulas.values() {
        let _ = formula.evaluate(|id| values.get(id).copied());
        // Giving a formula the id of an input creates a direct cycle.
        if let Some(id) = formula.fields().first() {
            let cyclic = BTreeMap::from([(id.clone(), formula.clone())]);
            assert!(matches!(
                evaluation_order(&cyclic),
                Err(FormulaError::Loop(_))
            ));
        }
    }
    match evaluation_order(&formulas) {
        Ok(order) => {
            assert_eq!(order.len(), formulas.len());
            let mut seen = std::collections::BTreeSet::new();
            for id in order {
                for dependency in formulas[&id].fields() {
                    assert!(!formulas.contains_key(dependency) || seen.contains(dependency));
                }
                assert!(seen.insert(id));
            }
        }
        Err(error) => assert!(matches!(error, FormulaError::Loop(_))),
    }
    let external = inputs(&formulas);
    let expected = formulas
        .values()
        .flat_map(Formula::fields)
        .filter(|id| !formulas.contains_key(*id))
        .cloned()
        .collect();
    assert_eq!(external, expected);
});
