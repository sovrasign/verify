//! Payment fields (envelope schema 18): a payment a signer agrees to while signing.
//!
//! The preparer seals the **terms** ([`PaymentTerms`]): who is paid, the currency, the lines
//! (fixed amounts, or formulas over the signers' answers) and the most that may be asked. The
//! total is computed exactly and rounded once ([`due`], [`due_at_signing`]); nobody types it. The
//! signer's own revision then writes the **value** ([`PaymentValue`]): a canonical JSON string
//! with the total, the card's brand and last four digits, and the very words the signer agreed
//! to. A card number, an expiry date or an address has no member, and an unknown member is
//! refused.
//!
//! The engine never talks to a payment processor and a signer's own device could invent a value,
//! so the signature record may also carry a **payment attestation** ([`check_attestation`]): a
//! JWS from the signing service, made like a phone attestation ([`crate::attestation`]), which
//! says that the processor reported a hold for exactly this value, field, envelope and
//! signature. Without one that counts, the verifier says that the payment was recorded at signing
//! and not checked with the processor. A payment is not an identity method: it never adds to a
//! signer's assurance.
//!
//! A held amount is not a paid one, and a PDF cannot know what happened later, so nothing here
//! says "paid".

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::algorithms::AlgorithmUse;
use crate::attestation::{self, RecordContext};
use crate::currency::{Currency, PaymentDue};
use crate::decimal::Decimal;
use crate::documents::is_bidi_control;
use crate::formats::{find_card_number, Format};
use crate::formula::{self, Formula, FormulaSpec};
use crate::messages as m;
use crate::model::{Field, FieldType, SigningOrder};
use crate::trust::TrustStore;
use crate::util::{rfc3339_from_unix, unix_from_rfc3339};

/// The JWS header `typ` of a payment attestation.
pub const PAYMENT_ATTESTATION_TYP: &str = "signpdf-payment+jwt";

/// The trust-store capability an issuer needs for its payment attestations to count
/// ([`crate::trust::TrustedIssuer::attests`]).
pub const ATTESTS_PAYMENT: &str = "payment";

/// The one payment processor of this version.
pub const PROCESSOR_STRIPE: &str = "stripe";

/// The most lines a payment has.
pub const MAX_PAYMENT_LINES: usize = 20;

/// The highest `max` the terms may set, in the currency's main unit. The `balance`, which nothing
/// collects, is held to it too rather than to the payment's own `max`.
pub const MAX_PAYMENT_MAJOR_UNITS: i64 = 1_000_000;

/// The longest payee, line label and refund terms, in characters.
pub const MAX_PAYEE_LEN: usize = 100;
pub const MAX_LINE_LABEL_LEN: usize = 120;
pub const MAX_REFUND_TERMS_LEN: usize = 500;

/// The longest statement (the words the signer agreed to), in characters.
pub const MAX_STATEMENT_LEN: usize = 2000;

const VALUE_VERSION: u32 = 1;

// ---- errors -----------------------------------------------------------------------------------

/// Why a payment's terms, amount or value are refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PaymentError {
    /// The id of the payment field.
    pub field: String,
    /// A stable code, catalogued in [`crate::messages`]: `payment_terms_invalid`,
    /// `payment_value_invalid`, `payment_amount_mismatch`, `payment_missing`,
    /// `payment_unexpected`, or, for an amount that cannot be computed, the code of the
    /// computation (`negative_amount`, `amount_over_maximum`, a formula code).
    pub code: &'static str,
    /// The member of the terms or value that is wrong (`currency`, `lines[0].label`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    /// For terms: the code of the formula or amount rule that is broken, when it is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// What is wrong, in English (it follows "payment field X ").
    pub message: String,
}

impl fmt::Display for PaymentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "payment field {} {}", self.field, self.message)
    }
}

impl std::error::Error for PaymentError {}

/// A broken rule before its field is known: the member and the sentence.
struct Broken {
    member: String,
    reason: Option<&'static str>,
    message: String,
}

fn broken(member: impl Into<String>, message: impl Into<String>) -> Broken {
    Broken {
        member: member.into(),
        reason: None,
        message: message.into(),
    }
}

impl Broken {
    fn because(mut self, reason: &'static str) -> Broken {
        self.reason = Some(reason);
        self
    }

    fn of(self, field: &str, code: &m::MessageCode) -> PaymentError {
        PaymentError {
            field: field.to_string(),
            code: code.code,
            member: Some(self.member).filter(|m| !m.is_empty()),
            reason: self.reason,
            message: self.message,
        }
    }
}

// ---- terms ------------------------------------------------------------------------------------

/// When the card is charged. The engine only records it.
pub const TIMINGS: [&str; 2] = ["completion", "signature"];

/// The sealed terms of a payment field ([`crate::model::Field::payment`]), checked by
/// [`check_terms`]. An unknown member makes the envelope unreadable, never silently ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentTerms {
    /// The payment processor: [`PROCESSOR_STRIPE`].
    pub processor: String,
    /// The payee's account with the processor (`acct_...`).
    pub account: String,
    /// Who is paid, as shown to the signer.
    pub payee: String,
    /// The payee's country, two capital letters.
    pub payee_country: String,
    /// The email address a signer writes to about the payment.
    pub contact: String,
    /// The currency's ISO 4217 code, one of 0 or 2 decimal places.
    pub currency: String,
    /// What is paid for, in order: 1 to [`MAX_PAYMENT_LINES`].
    pub lines: Vec<PaymentLine>,
    /// The highest total, in the currency's main unit.
    pub max: i64,
    /// When the card is charged: `completion` or `signature`.
    pub timing: String,
    /// The amounts include tax.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tax_included: bool,
    /// What is left to pay later. Recorded only: nothing collects it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balance: Option<PaymentLine>,
    /// The payee's refund terms, as shown to the signer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refund_terms: Option<String>,
    /// A test payment: no money moves.
    #[serde(default, skip_serializing_if = "is_false")]
    pub test: bool,
}

/// One line of a payment: a label, and a fixed amount or a formula.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentLine {
    pub label: String,
    /// A decimal written with exactly the currency's decimal places (`50.00`, `-5.00` for a
    /// discount).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<String>,
    /// A formula over the signers' answers, with the rules of a formula field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formula: Option<FormulaSpec>,
}

fn is_false(b: &bool) -> bool {
    !b
}

/// The currency of a payment: one people pay with, of 0 or 2 decimal places. Card processors
/// round three-decimal currencies their own way, so those are refused.
fn payment_currency(code: &str) -> Option<Currency> {
    Currency::from_code(code).filter(|c| matches!(c.minor_units(), 0 | 2))
}

/// Text a signer reads: 1 to `max` characters, not blank, without control or text-direction
/// characters (which can show it as something else), and without a card number.
fn check_text(member: &str, text: &str, max: usize, line_breaks: bool) -> Result<(), Broken> {
    if text.trim().is_empty() || text.chars().count() > max {
        return Err(broken(
            member,
            format!("needs a {member} of 1 to {max} characters"),
        ));
    }
    if text
        .chars()
        .any(|c| (c.is_control() && !(line_breaks && c == '\n')) || is_bidi_control(c))
    {
        return Err(broken(
            member,
            format!("has a control or text-direction character in its {member}"),
        ));
    }
    if find_card_number(text).is_some() {
        return Err(broken(member, format!("has a card number in its {member}")));
    }
    Ok(())
}

/// A slot, for the rules on who pays: its id, its order and its role. Up to envelope schema
/// version 18 the free-text role says who cannot pay; from 19 only the slot's action does, and the
/// caller gives an empty role for a slot that signs.
#[derive(Debug, Clone, Copy)]
pub struct PaymentSlot<'a> {
    pub id: &'a str,
    pub order: u32,
    pub role: &'a str,
}

/// Roles that do not sign for themselves, so they cannot pay: approvers and copy recipients.
fn role_cannot_pay(role: &str) -> bool {
    ["approver", "cc"]
        .iter()
        .any(|r| role.trim().eq_ignore_ascii_case(r))
}

/// The rules of every payment field among `fields`, and of the fields around them: one payment
/// field per signer, one currency for all, held by a slot that signs, and test terms on a test
/// document. The first broken one is a `payment_terms_invalid`. Fields without a payment always
/// pass.
pub fn check_payment_fields(
    fields: &[Field],
    slots: &[PaymentSlot<'_>],
    signing_order: SigningOrder,
    test_document: bool,
) -> Result<(), PaymentError> {
    let mut first: Option<&PaymentTerms> = None;
    let mut payers: BTreeSet<&str> = BTreeSet::new();
    for f in fields {
        let fail = |b: Broken| b.of(&f.id, m::PAYMENT_TERMS_INVALID);
        let terms = match (&f.payment, f.field_type) {
            (Some(t), FieldType::Payment) => t,
            (None, FieldType::Payment) => {
                return Err(fail(broken("payment", "has no payment terms")));
            }
            (Some(_), _) => {
                return Err(fail(broken(
                    "payment",
                    "has payment terms, but only payment fields do",
                )));
            }
            (None, _) => continue,
        };
        let order_of = |id: &str| slots.iter().find(|s| s.id == id).map(|s| s.order);
        check_terms(f, terms, fields, &order_of, signing_order).map_err(fail)?;
        if slots
            .iter()
            .any(|s| s.id == f.assigned_signer && role_cannot_pay(s.role))
        {
            return Err(fail(broken(
                "assigned_signer",
                format!(
                    "is assigned to {}, who approves or receives a copy: only a signer pays",
                    f.assigned_signer
                ),
            )));
        }
        if !payers.insert(&f.assigned_signer) {
            return Err(fail(broken(
                "assigned_signer",
                format!(
                    "is the second payment field of signer {}",
                    f.assigned_signer
                ),
            )));
        }
        if test_document && !terms.test {
            return Err(fail(broken(
                "test",
                "asks for a real payment in a test document",
            )));
        }
        let currency = &first.get_or_insert(terms).currency;
        if *currency != terms.currency {
            return Err(fail(broken(
                "currency",
                format!(
                    "is in {}, but another payment of the document is in {currency}",
                    terms.currency
                ),
            )));
        }
    }
    Ok(())
}

/// The rules of one payment field: its own members, and no setting of another field type.
fn check_terms(
    f: &Field,
    t: &PaymentTerms,
    fields: &[Field],
    order_of: &dyn Fn(&str) -> Option<u32>,
    signing_order: SigningOrder,
) -> Result<(), Broken> {
    for (set, member) in [
        (f.prefill.is_some(), "prefill"),
        (f.group.is_some(), "group"),
        (f.options.is_some(), "options"),
        (f.date_format.is_some(), "date_format"),
        (f.signing_date, "signing_date"),
        (f.number_format.is_some(), "number_format"),
        (f.value_format.is_some(), "value_format"),
        (f.length.is_some(), "length"),
        (f.check_message.is_some(), "check_message"),
        (f.formula.is_some(), "formula"),
    ] {
        if set {
            return Err(broken(
                member,
                format!("has a '{member}', which payment fields do not take"),
            ));
        }
    }
    for (text, member) in [(&f.label, "label"), (&f.name, "name")] {
        if text.as_deref().and_then(find_card_number).is_some() {
            return Err(broken(member, format!("has a card number in its {member}")));
        }
    }
    if t.processor != PROCESSOR_STRIPE {
        return Err(broken(
            "processor",
            format!("names the processor '{}', not stripe", t.processor),
        ));
    }
    let token = |s: &str, prefix: &str, max: usize| {
        s.strip_prefix(prefix).is_some_and(|rest| {
            (1..=max).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_alphanumeric())
        })
    };
    if !token(&t.account, "acct_", 64) {
        return Err(broken(
            "account",
            "needs an account: 'acct_' and 1 to 64 letters or digits",
        ));
    }
    check_text("payee", &t.payee, MAX_PAYEE_LEN, false)?;
    if t.payee_country.len() != 2 || !t.payee_country.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(broken(
            "payee_country",
            "needs the payee's country as two capital letters",
        ));
    }
    if Format::Email.check(&t.contact).is_err() || t.contact.trim() != t.contact {
        return Err(broken("contact", "needs an email address as its contact"));
    }
    let Some(currency) = payment_currency(&t.currency) else {
        return Err(broken(
            "currency",
            format!(
                "is in '{}', not a currency of 0 or 2 decimal places this build knows",
                t.currency
            ),
        ));
    };
    if !(1..=MAX_PAYMENT_LINES).contains(&t.lines.len()) {
        return Err(broken(
            "lines",
            format!("needs 1 to {MAX_PAYMENT_LINES} lines"),
        ));
    }
    if !(1..=MAX_PAYMENT_MAJOR_UNITS).contains(&t.max) {
        return Err(broken(
            "max",
            format!("needs a maximum from 1 to {MAX_PAYMENT_MAJOR_UNITS}"),
        ));
    }
    if !TIMINGS.contains(&t.timing.as_str()) {
        return Err(broken(
            "timing",
            format!("is charged at '{}', not completion or signature", t.timing),
        ));
    }
    if let Some(r) = &t.refund_terms {
        check_text("refund_terms", r, MAX_REFUND_TERMS_LEN, true)?;
    }
    let line =
        |l: &PaymentLine, at: &str| check_line(l, at, currency, f, fields, order_of, signing_order);
    for (i, l) in t.lines.iter().enumerate() {
        line(l, &format!("lines[{i}]"))?;
    }
    if let Some(b) = &t.balance {
        line(b, "balance")?;
    }
    // Amounts no answer can change must already be ones that can be asked for.
    let fixed = |lines: &[PaymentLine], max: i64, at: &str| {
        let mut sum = Decimal::ZERO;
        for l in lines {
            let Some(a) = &l.amount else { return Ok(()) };
            sum = Decimal::parse(a)
                .and_then(|a| sum.checked_add(&a))
                .map_err(|e| broken(at, format!("cannot be added up: {e}")).because(e.code()))?;
        }
        currency.payment_due(&sum, max).map(|_| ()).map_err(|e| {
            broken(at, format!("comes to {sum} {}: {e}", currency.code())).because(e.code())
        })
    };
    fixed(&t.lines, t.max, "lines")?;
    fixed(t.balance.as_slice(), MAX_PAYMENT_MAJOR_UNITS, "balance")
}

fn check_line(
    l: &PaymentLine,
    at: &str,
    currency: Currency,
    f: &Field,
    fields: &[Field],
    order_of: &dyn Fn(&str) -> Option<u32>,
    signing_order: SigningOrder,
) -> Result<(), Broken> {
    check_text(&format!("{at}.label"), &l.label, MAX_LINE_LABEL_LEN, false)?;
    match (&l.amount, &l.formula) {
        (Some(a), None) => {
            let canonical = Decimal::parse(a)
                .and_then(|d| d.with_scale_exact(currency.minor_units()))
                .is_ok_and(|d| d.to_string() == *a);
            if !canonical {
                return Err(broken(
                    format!("{at}.amount"),
                    format!(
                        "has the amount '{a}', not a decimal written with {} decimal places",
                        currency.minor_units()
                    ),
                ));
            }
            Ok(())
        }
        (None, Some(spec)) => {
            let at = format!("{at}.formula");
            let parsed = Formula::parse(&spec.expr)
                .map_err(|e| broken(&at, format!("has a formula that {e}")).because(e.code()))?;
            formula::check_spec(
                fields,
                spec,
                &parsed,
                &f.assigned_signer,
                order_of,
                signing_order,
            )
            .map_err(|(code, message)| {
                broken(&at, format!("has a formula that {message}")).because(code)
            })
        }
        _ => Err(broken(
            at,
            "has a line without exactly one of an amount or a formula",
        )),
    }
}

// ---- the amount -------------------------------------------------------------------------------

/// What a signer has to pay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DueStatus {
    /// An amount is due.
    Due,
    /// The total is zero: nothing to pay.
    None,
    /// The answers hide the payment field: nothing to pay, and the field keeps no value.
    Hidden,
    /// The signer has no payment field.
    NoPayment,
}

/// One computed line, rounded for display. The total is rounded once, from the exact lines, so
/// shown lines can add up to a cent more or less.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineDue {
    pub label: String,
    pub amount: String,
}

/// What a payment comes to with the answers given so far.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Due {
    pub status: DueStatus,
    /// The payment field, when the signer has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// The total as a decimal with the currency's decimal places (`250.00`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<String>,
    /// The total in the currency's minor units (25000), what a processor is asked to hold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minor: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<LineDue>,
    /// What is left to pay later, never part of the total.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balance: Option<LineDue>,
}

impl Due {
    fn nothing(status: DueStatus, field: Option<&Field>) -> Due {
        Due {
            status,
            field: field.map(|f| f.id.clone()),
            amount: None,
            minor: None,
            currency: None,
            lines: Vec::new(),
            balance: None,
        }
    }
}

/// The amount signer `signer` has to pay, from the envelope's `fields` (earlier signers' values in
/// them) and `given`, the signer's current entries by field id, as the envelope stores them: the
/// one computation behind the amount a page shows, the amount a service asks the processor to
/// hold, and the amount sealed at signing. Hidden fields count as empty and formula fields are
/// computed, exactly as at signing ([`crate::form::field_visibility`]).
pub fn due(
    fields: &[Field],
    signer: &str,
    given: &BTreeMap<String, String>,
) -> Result<Due, PaymentError> {
    let Some(f) = fields
        .iter()
        .find(|f| f.field_type == FieldType::Payment && f.assigned_signer == signer)
    else {
        return Ok(Due::nothing(DueStatus::NoPayment, None));
    };
    // Only the signer's own entries count: nobody answers for an earlier signer, and nobody types
    // a computed value.
    let given: &BTreeMap<String, String> = &given
        .iter()
        .filter(|(id, _)| {
            fields.iter().any(|x| {
                x.id == **id && x.assigned_signer == signer && x.field_type != FieldType::Formula
            })
        })
        .map(|(id, v)| (id.clone(), v.clone()))
        .collect();
    let seen = crate::form::field_visibility(fields, given).map_err(|e| PaymentError {
        field: f.id.clone(),
        code: e.code,
        member: None,
        reason: None,
        message: format!("cannot be computed: {e}"),
    })?;
    if seen.hidden.contains(&f.id) {
        return Ok(Due::nothing(DueStatus::Hidden, Some(f)));
    }
    let stored = |x: &Field| {
        if seen.hidden.contains(&x.id) {
            return String::new();
        }
        if let Some(v) = seen.formulas.get(&x.id) {
            return v.clone();
        }
        crate::form::live_answer(x, given)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    compute(fields, f, &stored)
}

/// The amount of payment field `f`, from the values sealed in `fields`: what [`due`] gave when
/// the signer signed. `f` must not be hidden.
pub fn due_at_signing(fields: &[Field], f: &Field) -> Result<Due, PaymentError> {
    compute(fields, f, &|x: &Field| {
        x.value.as_deref().unwrap_or_default().trim().to_string()
    })
}

fn compute(
    fields: &[Field],
    f: &Field,
    stored: &dyn Fn(&Field) -> String,
) -> Result<Due, PaymentError> {
    let fail = |code: &'static str, member: Option<String>, message: String| PaymentError {
        field: f.id.clone(),
        code,
        member,
        reason: None,
        message,
    };
    let invalid = |what: &str| {
        broken(what, "has terms this build cannot compute").of(&f.id, m::PAYMENT_TERMS_INVALID)
    };
    let terms = f.payment.as_ref().ok_or_else(|| invalid("payment"))?;
    let currency = payment_currency(&terms.currency).ok_or_else(|| invalid("currency"))?;
    let exact = |l: &PaymentLine, at: String| -> Result<Decimal, PaymentError> {
        match (&l.amount, &l.formula) {
            (Some(a), None) => Decimal::parse(a).map_err(|_| invalid(&at)),
            (None, Some(spec)) => {
                let parsed = Formula::parse(&spec.expr).map_err(|_| invalid(&at))?;
                formula::evaluate_spec(fields, spec, &parsed, stored)
                    .map_err(|(code, message)| fail(code, Some(at), message))
            }
            _ => Err(invalid(&at)),
        }
    };
    let shown = |l: &PaymentLine, amount: &Decimal, at: &str| -> Result<LineDue, PaymentError> {
        let amount = currency.round(amount).map_err(|e| {
            fail(
                e.code(),
                Some(at.to_string()),
                format!("cannot be computed: {e}"),
            )
        })?;
        Ok(LineDue {
            label: l.label.clone(),
            amount: amount.to_string(),
        })
    };
    let total_of = |sum: &Decimal, max: i64, at: &str| {
        currency.payment_due(sum, max).map_err(|e| {
            fail(
                e.code(),
                Some(at.to_string()),
                format!("comes to {sum} {}: {e}", currency.code()),
            )
        })
    };
    let mut sum = Decimal::ZERO;
    let mut lines = Vec::new();
    for (i, l) in terms.lines.iter().enumerate() {
        let at = format!("lines[{i}]");
        let amount = exact(l, at.clone())?;
        sum = sum.checked_add(&amount).map_err(|e| {
            fail(
                e.code(),
                Some(at.clone()),
                format!("cannot be added up: {e}"),
            )
        })?;
        lines.push(shown(l, &amount, &at)?);
    }
    let minor = match total_of(&sum, terms.max, "lines")? {
        PaymentDue::Nothing => 0,
        PaymentDue::Amount(n) => n,
    };
    let balance = match &terms.balance {
        Some(b) => {
            let amount = exact(b, "balance".into())?;
            total_of(&amount, MAX_PAYMENT_MAJOR_UNITS, "balance")?;
            Some(shown(b, &amount, "balance")?)
        }
        None => None,
    };
    let amount = currency
        .from_minor_units(minor)
        .map_err(|e| fail(e.code(), None, format!("cannot be computed: {e}")))?;
    Ok(Due {
        status: if minor == 0 {
            DueStatus::None
        } else {
            DueStatus::Due
        },
        field: Some(f.id.clone()),
        amount: Some(amount.to_string()),
        minor: Some(minor),
        currency: Some(currency.code().to_string()),
        lines,
        balance,
    })
}

// ---- the value --------------------------------------------------------------------------------

/// What happened with a payment when its signer signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentStatus {
    /// The processor holds the amount on the signer's card.
    Held,
    /// The total was zero.
    None,
    /// The payment was optional, and the signer signed without paying.
    Skipped,
}

impl PaymentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            PaymentStatus::Held => "held",
            PaymentStatus::None => "none",
            PaymentStatus::Skipped => "skipped",
        }
    }
}

/// The card brands a value may name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CardBrand {
    Visa,
    Mastercard,
    Amex,
    Discover,
    Diners,
    Jcb,
    Unionpay,
    Other,
}

impl CardBrand {
    /// The brand's own name, the same in every language; "Card" for a brand not listed.
    pub fn name(self) -> &'static str {
        match self {
            CardBrand::Visa => "Visa",
            CardBrand::Mastercard => "Mastercard",
            CardBrand::Amex => "American Express",
            CardBrand::Discover => "Discover",
            CardBrand::Diners => "Diners Club",
            CardBrand::Jcb => "JCB",
            CardBrand::Unionpay => "UnionPay",
            CardBrand::Other => "Card",
        }
    }
}

/// The wallet a card was paid from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Wallet {
    ApplePay,
    GooglePay,
}

/// A card hold the service read back from the processor, and what the signer agreed to: what
/// [`value_for`] seals beside the amount.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hold {
    /// The processor's reference (`pi_...`).
    pub reference: String,
    pub brand: CardBrand,
    /// The card's last four digits.
    pub last4: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet: Option<Wallet>,
    /// When the service confirmed the hold, `YYYY-MM-DDTHH:MM:SSZ`.
    pub at: String,
    /// The signer agreed that the payee keeps the card for later.
    pub keep_card: bool,
    /// The id of the words the signer agreed to, their language, and the words themselves.
    pub text: String,
    pub lang: String,
    pub statement: String,
}

/// The value of a payment field, as the envelope stores it: this structure as JSON, members in
/// this order, without spaces. `none` and `skipped` keep only the first four members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentValue {
    pub v: u32,
    pub status: PaymentStatus,
    pub amount: String,
    pub currency: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<CardBrand>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet: Option<Wallet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_card: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement: Option<String>,
}

impl PaymentValue {
    /// The canonical text.
    pub fn encode(&self) -> String {
        serde_json::to_string(self).expect("a payment value always serializes")
    }

    /// Whether the members belong to the status and each has its form.
    fn check(&self) -> Result<(), Broken> {
        if self.v != VALUE_VERSION {
            return Err(broken(
                "v",
                "has a value of a version this build does not know",
            ));
        }
        let currency = payment_currency(&self.currency)
            .ok_or_else(|| broken("currency", "has a value in an unknown currency"))?;
        let canonical = Decimal::parse(&self.amount)
            .and_then(|d| d.with_scale_exact(currency.minor_units()))
            .is_ok_and(|d| !d.is_negative() && d.to_string() == self.amount);
        if !canonical {
            return Err(broken(
                "amount",
                "has a value whose amount is not canonical",
            ));
        }
        if self.status != PaymentStatus::Held {
            let extra = [
                ("reference", self.reference.is_some()),
                ("brand", self.brand.is_some()),
                ("last4", self.last4.is_some()),
                ("wallet", self.wallet.is_some()),
                ("at", self.at.is_some()),
                ("keep_card", self.keep_card.is_some()),
                ("text", self.text.is_some()),
                ("lang", self.lang.is_some()),
                ("statement", self.statement.is_some()),
            ];
            return match extra.iter().find(|(_, set)| *set) {
                Some((member, _)) => Err(broken(
                    *member,
                    format!(
                        "has a '{member}', which a value with status '{}' does not take",
                        self.status.as_str()
                    ),
                )),
                None => Ok(()),
            };
        }
        let missing = |member: &str| broken(member, format!("has a value without '{member}'"));
        let bad = |member: &str, needs: &str| {
            broken(
                member,
                format!("has a value whose '{member}' is not {needs}"),
            )
        };
        let reference = self
            .reference
            .as_deref()
            .ok_or_else(|| missing("reference"))?;
        if !reference.strip_prefix("pi_").is_some_and(|r| {
            (1..=128).contains(&r.len())
                && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }) {
            return Err(bad(
                "reference",
                "'pi_' and 1 to 128 letters, digits or underscores",
            ));
        }
        self.brand.ok_or_else(|| missing("brand"))?;
        let last4 = self.last4.as_deref().ok_or_else(|| missing("last4"))?;
        if last4.len() != 4 || !last4.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad("last4", "four digits"));
        }
        let at = self.at.as_deref().ok_or_else(|| missing("at"))?;
        if unix_from_rfc3339(at).map(rfc3339_from_unix).as_deref() != Some(at) {
            return Err(bad("at", "a UTC time in seconds"));
        }
        self.keep_card.ok_or_else(|| missing("keep_card"))?;
        let word = |member: &str, v: &Option<String>, max: usize, more: &str| {
            let v = v.as_deref().ok_or_else(|| missing(member))?;
            let ok = (1..=max).contains(&v.len())
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || more.contains(c));
            if ok {
                Ok(())
            } else {
                Err(bad(
                    member,
                    &format!("1 to {max} letters, digits or '{more}'"),
                ))
            }
        };
        word("text", &self.text, 64, "-_.")?;
        word("lang", &self.lang, 35, "-")?;
        let statement = self
            .statement
            .as_deref()
            .ok_or_else(|| missing("statement"))?;
        check_text("statement", statement, MAX_STATEMENT_LEN, true)
    }
}

/// Read a payment value and hold it to its form: known members only, those of its status, and
/// the canonical text. `field` names it in the error (`payment_value_invalid`).
pub fn parse_value(field: &str, value: &str) -> Result<PaymentValue, PaymentError> {
    let fail = |b: Broken| b.of(field, m::PAYMENT_VALUE_INVALID);
    let v: PaymentValue = serde_json::from_str(value)
        .map_err(|_| fail(broken("", "has a value that is not a payment")))?;
    v.check().map_err(fail)?;
    if v.encode() != value {
        return Err(fail(broken(
            "",
            "has a value that is not in canonical form",
        )));
    }
    Ok(v)
}

/// Build the canonical value of a payment that comes to `due`: `held` with a `hold`, `none` when
/// nothing is due, `skipped` without a hold. A page and a service both use this, never their own
/// JSON. Whether an optional payment may be skipped is checked at signing.
pub fn value_for(due: &Due, hold: Option<&Hold>) -> Result<String, PaymentError> {
    let field = due.field.clone().unwrap_or_default();
    let (Some(amount), Some(currency)) = (due.amount.clone(), due.currency.clone()) else {
        return Err(broken("", "takes no value: it is hidden or not there")
            .of(&field, m::PAYMENT_UNEXPECTED));
    };
    let status = match (due.status, hold) {
        (DueStatus::Due, Some(_)) => PaymentStatus::Held,
        (DueStatus::Due, None) => PaymentStatus::Skipped,
        (_, None) => PaymentStatus::None,
        (_, Some(_)) => {
            return Err(
                broken("", "has a card hold, but nothing is due").of(&field, m::PAYMENT_UNEXPECTED)
            );
        }
    };
    let value = PaymentValue {
        v: VALUE_VERSION,
        status,
        amount,
        currency,
        reference: hold.map(|h| h.reference.clone()),
        brand: hold.map(|h| h.brand),
        last4: hold.map(|h| h.last4.clone()),
        wallet: hold.and_then(|h| h.wallet),
        at: hold.map(|h| h.at.clone()),
        keep_card: hold.map(|h| h.keep_card),
        text: hold.map(|h| h.text.clone()),
        lang: hold.map(|h| h.lang.clone()),
        statement: hold.map(|h| h.statement.clone()),
    };
    value
        .check()
        .map_err(|b| b.of(&field, m::PAYMENT_VALUE_INVALID))?;
    Ok(value.encode())
}

/// Hold the value of visible payment field `f` to its terms and to the answers sealed in
/// `fields`: used by the engine before it signs and by the verifier afterwards. Returns the value
/// and the amount it was checked against.
pub fn check_value(fields: &[Field], f: &Field) -> Result<(PaymentValue, Due), PaymentError> {
    let fail = |code: &m::MessageCode, message: String| broken("", message).of(&f.id, code);
    let due = due_at_signing(fields, f)?;
    let Some(raw) = f.value.as_deref() else {
        return Err(fail(m::PAYMENT_MISSING, "has no payment".into()));
    };
    let value = parse_value(&f.id, raw)?;
    let nothing_due = due.status == DueStatus::None;
    match value.status {
        PaymentStatus::None if !nothing_due => {
            return Err(fail(
                m::PAYMENT_UNEXPECTED,
                "says that nothing was due, but its lines come to more than zero".into(),
            ));
        }
        PaymentStatus::Held | PaymentStatus::Skipped if nothing_due => {
            return Err(fail(
                m::PAYMENT_UNEXPECTED,
                format!("is '{}', but nothing was due", value.status.as_str()),
            ));
        }
        PaymentStatus::Skipped if f.required => {
            return Err(fail(
                m::PAYMENT_MISSING,
                "was skipped, but the document requires it".into(),
            ));
        }
        _ => {}
    }
    if due.amount.as_ref() != Some(&value.amount) || due.currency.as_ref() != Some(&value.currency)
    {
        return Err(fail(
            m::PAYMENT_AMOUNT_MISMATCH,
            format!(
                "records {} {}, but its terms and the answers come to {} {}",
                value.currency,
                value.amount,
                due.currency.as_deref().unwrap_or_default(),
                due.amount.as_deref().unwrap_or_default()
            ),
        ));
    }
    Ok((value, due))
}

/// The two lines drawn in a payment field's box, in English in every language, as the engine's
/// other words are.
pub(crate) fn drawn_lines(terms: &PaymentTerms, v: &PaymentValue) -> [String; 2] {
    let mut first = format!("{} {}", v.currency, v.amount);
    if terms.test {
        first.push_str(" \u{B7} TEST, not a real payment");
    }
    let second = match v.status {
        PaymentStatus::Held => format!(
            // The signer wrote the value: the page never says that anyone confirmed the hold.
            "hold recorded \u{B7} {} \u{2022}\u{2022}\u{2022}\u{2022} {} \u{B7} {}",
            v.brand.unwrap_or(CardBrand::Other).name(),
            v.last4.as_deref().unwrap_or_default(),
            v.at.as_deref()
                .and_then(|a| a.get(..10))
                .unwrap_or_default()
        ),
        PaymentStatus::None => "no payment due".to_string(),
        PaymentStatus::Skipped => "not paid".to_string(),
    };
    [first, second]
}

// ---- the attestation --------------------------------------------------------------------------

/// What a payment attestation says besides the claims every attestation has: one exact payment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentClaims {
    /// The envelope and the payment field.
    pub envelope: String,
    pub field: String,
    pub processor: String,
    pub account: String,
    pub reference: String,
    /// Always `held`.
    pub status: String,
    pub amount: String,
    pub currency: String,
    /// SHA-256 (hex) of the whole canonical value, so the card, the time, the keep-card answer
    /// and the agreed words are confirmed with it.
    pub value: String,
    /// Always there, true or false.
    pub test: bool,
}

/// The claims a payment attestation must carry for the value of payment field `f` of envelope
/// `envelope_id`: what the service signs, and what the engine and the verifier compare with. Only
/// a `held` value has any.
pub fn claims_for(
    envelope_id: &str,
    f: &Field,
    value: &str,
) -> Result<PaymentClaims, PaymentError> {
    let terms = f.payment.as_ref().ok_or_else(|| {
        broken("payment", "has no payment terms").of(&f.id, m::PAYMENT_TERMS_INVALID)
    })?;
    let v = parse_value(&f.id, value)?;
    let (PaymentStatus::Held, Some(reference)) = (v.status, v.reference) else {
        return Err(broken("status", "has no hold to attest").of(&f.id, m::PAYMENT_VALUE_INVALID));
    };
    Ok(PaymentClaims {
        envelope: envelope_id.to_string(),
        field: f.id.clone(),
        processor: terms.processor.clone(),
        account: terms.account.clone(),
        reference,
        status: PaymentStatus::Held.as_str().to_string(),
        amount: v.amount,
        currency: v.currency,
        value: crate::crypto::sha256_hex(value.as_bytes()),
        test: terms.test,
    })
}

impl PaymentClaims {
    /// The first claim that is not the one expected, if any.
    fn difference(&self, expected: &PaymentClaims) -> Option<&'static str> {
        [
            ("envelope", self.envelope == expected.envelope),
            ("field", self.field == expected.field),
            ("processor", self.processor == expected.processor),
            ("account", self.account == expected.account),
            ("reference", self.reference == expected.reference),
            ("status", self.status == expected.status),
            ("amount", self.amount == expected.amount),
            ("currency", self.currency == expected.currency),
            ("test", self.test == expected.test),
            ("value", self.value == expected.value),
        ]
        .into_iter()
        .find_map(|(name, same)| (!same).then_some(name))
    }

    fn check(&self, expected: &PaymentClaims) -> Result<(), String> {
        match self.difference(expected) {
            Some(name) => Err(format!("its '{name}' is not the document's")),
            None => Ok(()),
        }
    }
}

const KIND: attestation::Kind = attestation::Kind {
    typ: PAYMENT_ATTESTATION_TYP,
    capability: ATTESTS_PAYMENT,
    what: "payments",
};

/// A payment attestation that counts: who made it, and the algorithms it relies on, which the
/// caller judges by its algorithm policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedPayment {
    pub issuer: String,
    pub algorithms: Vec<AlgorithmUse>,
}

/// Check payment attestation `jws` of a signature record: the checks every attestation gets
/// (type, issuer trusted with [`ATTESTS_PAYMENT`], signature, key, audience, nonce, times), and
/// then that each claim is `expected` ([`claims_for`]). `Err` says, in a phrase, why it does not
/// count. Before a signature exists (a service checking its own attestation), the record's
/// `signed_at` and `signing_time` are the present time.
pub fn check_attestation(
    jws: &str,
    record: &RecordContext<'_>,
    expected: &PaymentClaims,
    trust: &TrustStore,
) -> Result<CheckedPayment, String> {
    let checked = attestation::check::<PaymentClaims>(jws, &KIND, record, trust)?;
    checked.claims.check(expected)?;
    Ok(CheckedPayment {
        issuer: checked.issuer,
        algorithms: checked.algorithms,
    })
}

/// Whether attestation `jws` has the type of a payment attestation (nothing is verified).
pub fn is_payment_attestation(jws: &str) -> bool {
    attestation::peek_typ(jws).as_deref() == Some(PAYMENT_ATTESTATION_TYP)
}

/// Hold a payment attestation to a value **without** checking who signed it: what the engine,
/// which has no trust store when it signs, can refuse.
pub(crate) fn claims_match(jws: &str, expected: &PaymentClaims) -> Result<(), String> {
    let (_, claims) = attestation::peek::<PaymentClaims>(jws, PAYMENT_ATTESTATION_TYP)
        .ok_or("it cannot be read, or a claim is missing")?;
    claims.check(expected)
}

// ---- the report -------------------------------------------------------------------------------

/// One payment of a signed document, for a reader
/// ([`crate::workflow::VerificationReport::payments`]). It says what was agreed and held when the
/// signer signed; the charge and any refund are not in the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentSummary {
    pub signer: String,
    pub field: String,
    pub payee: String,
    pub payee_country: String,
    pub contact: String,
    pub processor: String,
    pub account: String,
    pub currency: String,
    pub lines: Vec<LineDue>,
    /// The total, with the currency's decimal places.
    pub total: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balance: Option<LineDue>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tax_included: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refund_terms: Option<String>,
    /// When the terms say the card is charged.
    pub timing: String,
    pub required: bool,
    /// The sealed value, member by member (without `v`, `amount` and `currency`).
    pub status: PaymentStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<CardBrand>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet: Option<Wallet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_card: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement: Option<String>,
    /// The issuer whose attestation counts for this payment; none when it was only recorded at
    /// signing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_by: Option<String>,
    /// A test payment: no money moved.
    #[serde(default, skip_serializing_if = "is_false")]
    pub test: bool,
}

impl PaymentSummary {
    pub(crate) fn new(
        f: &Field,
        terms: &PaymentTerms,
        v: PaymentValue,
        due: Due,
        confirmed_by: Option<String>,
    ) -> PaymentSummary {
        PaymentSummary {
            signer: f.assigned_signer.clone(),
            field: f.id.clone(),
            payee: terms.payee.clone(),
            payee_country: terms.payee_country.clone(),
            contact: terms.contact.clone(),
            processor: terms.processor.clone(),
            account: terms.account.clone(),
            currency: v.currency,
            lines: due.lines,
            total: v.amount,
            balance: due.balance,
            tax_included: terms.tax_included,
            refund_terms: terms.refund_terms.clone(),
            timing: terms.timing.clone(),
            required: f.required,
            status: v.status,
            reference: v.reference,
            brand: v.brand,
            last4: v.last4,
            wallet: v.wallet,
            at: v.at,
            keep_card: v.keep_card,
            text: v.text,
            lang: v.lang,
            statement: v.statement,
            confirmed_by,
            test: terms.test,
        }
    }

    /// The payment in plain English for a reader, one sentence or line each, with `who` for the
    /// signer: what the certificate of completion and the command line say. It never says that
    /// anything was paid: a document cannot know it.
    pub fn describe(&self, who: &str) -> Vec<String> {
        let money = |amount: &str| format!("{} {amount}", self.currency);
        let total = money(&self.total);
        let payee = format!("{} ({})", self.payee, self.payee_country);
        let mut out = vec![match self.status {
            PaymentStatus::Held => format!("{who} agreed to pay {total} to {payee}."),
            PaymentStatus::None => format!("{who} had nothing to pay to {payee}: {total}."),
            PaymentStatus::Skipped => {
                format!("{who} did not make the optional payment of {total} to {payee}.")
            }
        }];
        if self.test {
            out.push("This is a test payment: no money moved.".into());
        }
        if self.status == PaymentStatus::Held {
            let hold = format!(
                "a hold on {} \u{2022}\u{2022}\u{2022}\u{2022} {} on {}",
                self.brand.unwrap_or(CardBrand::Other).name(),
                self.last4.as_deref().unwrap_or("?"),
                crate::workflow::human_time(self.at.as_deref().unwrap_or("?")),
            );
            let processor = match self.processor.as_str() {
                PROCESSOR_STRIPE => "Stripe",
                other => other,
            };
            out.push(match &self.confirmed_by {
                Some(issuer) => format!("{issuer} confirms that {processor} reported {hold}."),
                None => format!(
                    "A{}: recorded at signing, not checked with the payment processor.",
                    &hold[1..]
                ),
            });
            out.push("The charge and any refund are not in this file.".into());
        }
        for l in &self.lines {
            out.push(format!("  {}: {}", l.label, money(&l.amount)));
        }
        if self.tax_included {
            out.push("  Tax is included.".into());
        }
        if let Some(b) = &self.balance {
            out.push(format!(
                "  Not part of this payment: {}, {}",
                b.label,
                money(&b.amount)
            ));
        }
        if let Some(r) = &self.refund_terms {
            out.push(format!("  Refunds: {}", r.replace('\n', " ")));
        }
        out.push(format!("  Questions about the payment: {}", self.contact));
        if let Some(r) = &self.reference {
            out.push(format!("  Reference: {r}, account {}", self.account));
        }
        if let (Some(statement), Some(lang)) = (&self.statement, &self.lang) {
            out.push(format!(
                "  Agreed words ({lang}): {}",
                statement.replace('\n', " ")
            ));
        }
        if self.keep_card == Some(true) {
            out.push("  The signer checked the box to save the card details.".into());
        }
        out
    }
}
