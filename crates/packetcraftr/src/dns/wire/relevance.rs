// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet, VecDeque},
};

use bytes::Bytes;
use packetcraftr_core::protocol::application::dns::{Limits, decode_name};

use crate::dns::CLASS_IN;
use crate::dns::{Name, QueryType, Record, RecordValue, RejectedRecord, Section};

const TYPE_NS: u16 = 2;
const TYPE_CNAME: u16 = 5;
const TYPE_SOA: u16 = 6;
const TYPE_DNAME: u16 = 39;
const TYPE_DS: u16 = 43;
const TYPE_RRSIG: u16 = 46;
const TYPE_NSEC: u16 = 47;
const TYPE_NSEC3: u16 = 50;
const RRSIG_SIGNER_OFFSET: usize = 18;

type CanonicalName = Vec<Vec<u8>>;

pub(super) struct RelevantRecords {
    pub(super) answers: Vec<Record>,
    pub(super) authorities: Vec<Record>,
    pub(super) additionals: Vec<Record>,
    pub(super) rejected_records: Vec<RejectedRecord>,
    pub(super) rejected_record_count: usize,
}

pub(super) fn filter_relevant_records(
    query_name: &Name,
    query_type: QueryType,
    answers: Vec<Record>,
    authorities: Vec<Record>,
    additionals: Vec<Record>,
    rejected_limit: usize,
) -> RelevantRecords {
    let (relevant_names, mut accepted_answers) = accepted_answers(query_name, query_type, &answers);
    retain_dname_evidence(&answers, &mut accepted_answers);
    let wildcards = wildcard_expansions(&answers, &accepted_answers);
    let accepted_authorities = accepted_authorities(&relevant_names, &authorities, &wildcards);
    let references = referenced_names(
        &answers,
        &accepted_answers,
        &authorities,
        &accepted_authorities,
    );
    let accepted_additionals = accepted_additionals(&references, &additionals);
    let mut audit = RejectionAudit::new(rejected_limit);
    let answers = audit.retain(
        Section::Answer,
        answers,
        &accepted_answers,
        "record owner/type is unrelated to the validated question or alias chain",
    );
    let authorities = audit.retain(
        Section::Authority,
        authorities,
        &accepted_authorities,
        "authority is not an IN-class SOA/NS/DS/NSEC/NSEC3 record (or its RRSIG) for the validated question's zone",
    );
    let additionals = audit.retain(
        Section::Additional,
        additionals,
        &accepted_additionals,
        "additional record is not IN-class address glue referenced by accepted data",
    );

    RelevantRecords {
        answers,
        authorities,
        additionals,
        rejected_records: audit.records,
        rejected_record_count: audit.count,
    }
}

fn accepted_answers(
    query_name: &Name,
    query_type: QueryType,
    answers: &[Record],
) -> (Vec<Name>, Vec<bool>) {
    let mut owners: HashMap<CanonicalName, Vec<usize>> = HashMap::new();
    for (index, record) in answers.iter().enumerate() {
        if record.class == CLASS_IN {
            owners
                .entry(canonical(&record.owner))
                .or_default()
                .push(index);
        }
    }
    let mut relevant_names = vec![query_name.clone()];
    let mut visited = HashSet::from([canonical(query_name)]);
    let mut queue = VecDeque::from([canonical(query_name)]);
    let mut accepted = vec![false; answers.len()];
    // Each indexed record consumes one unit; removing its owner prevents revisits.
    let mut budget = answers.len();
    while let Some(owner) = queue.pop_front() {
        for index in owners.remove(&owner).unwrap_or_default() {
            let Some(remaining) = budget.checked_sub(1) else {
                return (relevant_names, accepted);
            };
            budget = remaining;
            let Some(record) = answers.get(index) else {
                continue;
            };
            let keep = matches!(record.value, RecordValue::Cname(_))
                || query_type == QueryType::ANY
                || record.value.type_code() == query_type.code()
                || rrsig_covered_type(&record.value)
                    .is_some_and(|covered| covered == TYPE_CNAME || covered == query_type.code());
            if let Some(slot) = accepted.get_mut(index) {
                *slot = keep;
            }
            if let RecordValue::Cname(target) = &record.value {
                let key = canonical(target);
                if visited.insert(key.clone()) {
                    queue.push_back(key);
                    relevant_names.push(target.clone());
                }
            }
        }
    }
    (relevant_names, accepted)
}

fn retain_dname_evidence(answers: &[Record], accepted: &mut [bool]) {
    let mut dnames: HashMap<CanonicalName, HashMap<CanonicalName, Vec<usize>>> = HashMap::new();
    for (index, record) in answers.iter().enumerate() {
        let Some(rdata) = unknown_rdata(&record.value, TYPE_DNAME) else {
            continue;
        };
        let Some((target, end)) = uncompressed_name(rdata, 0) else {
            continue;
        };
        if record.class == CLASS_IN && end == rdata.len() {
            dnames
                .entry(canonical(&record.owner))
                .or_default()
                .entry(canonical(&target))
                .or_default()
                .push(index);
        }
    }
    if dnames.is_empty() {
        return;
    }
    let mut signed_owners = HashSet::new();
    for (index, record) in answers.iter().enumerate() {
        let RecordValue::Cname(target) = &record.value else {
            continue;
        };
        if !accepted[index] {
            continue;
        }
        let owner = canonical(&record.owner);
        let target = canonical(target);
        // A DNAME substitution leaves at least one complete leading label unchanged.
        for (label, _) in owner
            .iter()
            .zip(&target)
            .take_while(|(a, b)| a == b)
            .enumerate()
        {
            let suffix = &owner[label + 1..];
            let Some(indexes) = dnames
                .get_mut(suffix)
                .and_then(|targets| targets.remove(&target[label + 1..]))
            else {
                continue;
            };
            signed_owners.insert(suffix.to_vec());
            for index in indexes {
                accepted[index] = true;
            }
        }
    }
    for (record, accepted) in answers.iter().zip(accepted) {
        if record.class == CLASS_IN
            && rrsig_covered_type(&record.value) == Some(TYPE_DNAME)
            && signed_owners.contains(&canonical(&record.owner))
        {
            *accepted = true;
        }
    }
}

fn canonical(name: &Name) -> CanonicalName {
    name.labels()
        .iter()
        .map(|label| label.to_ascii_lowercase())
        .collect()
}

#[derive(PartialEq, Eq, Hash)]
struct WildcardExpansion {
    zone: CanonicalName,
    next_closer: CanonicalName,
}

fn wildcard_expansions(answers: &[Record], accepted: &[bool]) -> HashSet<WildcardExpansion> {
    let accepted_answers = answers
        .iter()
        .zip(accepted)
        .filter_map(|(record, accepted)| accepted.then_some(record));
    let rrsets: HashSet<_> = accepted_answers
        .clone()
        .filter(|record| record.value.type_code() != TYPE_RRSIG)
        .map(|record| (canonical(&record.owner), record.value.type_code()))
        .collect();
    accepted_answers
        .filter_map(|record| {
            let rdata = unknown_rdata(&record.value, TYPE_RRSIG)?;
            let covered = rrsig_covered_type(&record.value)?;
            let owner = canonical(&record.owner);
            let labels = usize::from(*rdata.get(3)?);
            let closer_start = owner.len().checked_sub(labels + 1)?;
            if (closer_start == 0 && owner.first().is_some_and(|label| label == b"*"))
                || !rrsets.contains(&(owner.clone(), covered))
            {
                return None;
            }
            let (signer, end) = uncompressed_name(rdata, RRSIG_SIGNER_OFFSET)?;
            let zone = canonical(&signer);
            (end < rdata.len() && labels >= zone.len() && owner.ends_with(&zone)).then(|| {
                WildcardExpansion {
                    zone,
                    next_closer: owner[closer_start..].to_vec(),
                }
            })
        })
        .collect()
}

impl WildcardExpansion {
    fn covered_by_nsec(&self, owner: &[Vec<u8>], next: &[Vec<u8>]) -> bool {
        if !owner.ends_with(&self.zone)
            || !next.ends_with(&self.zone)
            || next.ends_with(&self.next_closer)
        {
            return false;
        }
        // DNSSEC canonical name order compares labels starting at the root.
        let after_owner = owner.iter().rev().cmp(self.next_closer.iter().rev()) == Ordering::Less;
        let before_next = self.next_closer.iter().rev().cmp(next.iter().rev()) == Ordering::Less;
        if owner.iter().rev().cmp(next.iter().rev()) == Ordering::Less {
            after_owner && before_next
        } else {
            next == self.zone && after_owner
        }
    }
}

fn accepted_authorities(
    relevant_names: &[Name],
    authorities: &[Record],
    wildcards: &HashSet<WildcardExpansion>,
) -> Vec<bool> {
    let mut ancestors = HashSet::new();
    for name in relevant_names {
        let key = canonical(name);
        for start in 0..=key.len() {
            if let Some(suffix) = key.get(start..) {
                ancestors.insert(suffix.to_vec());
            }
        }
    }
    let keys: Vec<_> = authorities
        .iter()
        .map(|record| canonical(&record.owner))
        .collect();
    let apexes: HashSet<&[Vec<u8>]> = authorities
        .iter()
        .zip(&keys)
        .filter(|(record, key)| {
            record.class == CLASS_IN
                && ancestors.contains(*key)
                && matches!(record.value, RecordValue::Ns(_) | RecordValue::Soa { .. })
        })
        .map(|(_, key)| key.as_slice())
        .collect();
    let below_apex = |key: &[Vec<u8>]| {
        (0..=key.len()).any(|start| {
            key.get(start..)
                .is_some_and(|suffix| apexes.contains(suffix))
        })
    };
    let wildcard_nsec: Vec<_> = authorities
        .iter()
        .zip(&keys)
        .map(|(record, key)| {
            if wildcards.is_empty() || record.class != CLASS_IN {
                return false;
            }
            let next = unknown_rdata(&record.value, TYPE_NSEC).and_then(|rdata| {
                let (next, end) = uncompressed_name(rdata, 0)?;
                (end < rdata.len()).then(|| canonical(&next))
            });
            next.is_some_and(|next| {
                wildcards
                    .iter()
                    .any(|wildcard| wildcard.covered_by_nsec(key, &next))
            })
        })
        .collect();
    let wildcard_nsec_owners: HashSet<_> = keys
        .iter()
        .zip(&wildcard_nsec)
        .filter_map(|(key, matched)| matched.then_some(key))
        .collect();
    authorities
        .iter()
        .zip(&keys)
        .zip(wildcard_nsec)
        .map(|((record, key), wildcard_nsec)| {
            record.class == CLASS_IN
                && match rrsig_covered_type(&record.value)
                    .unwrap_or_else(|| record.value.type_code())
                {
                    TYPE_NS | TYPE_SOA | TYPE_DS => ancestors.contains(key),
                    TYPE_NSEC => {
                        ancestors.contains(key)
                            || below_apex(key)
                            || wildcard_nsec
                            || (record.value.type_code() == TYPE_RRSIG
                                && wildcard_nsec_owners.contains(key))
                    }
                    TYPE_NSEC3 => {
                        ancestors.contains(key)
                            || key
                                .split_first()
                                .is_some_and(|(_, parent)| ancestors.contains(parent))
                    }
                    _ => false,
                }
        })
        .collect()
}

fn rrsig_covered_type(value: &RecordValue) -> Option<u16> {
    unknown_rdata(value, TYPE_RRSIG)?
        .first_chunk::<2>()
        .map(|covered| u16::from_be_bytes(*covered))
}

fn unknown_rdata(value: &RecordValue, expected_type: u16) -> Option<&Bytes> {
    match value {
        RecordValue::Unknown { type_code, rdata } if *type_code == expected_type => Some(rdata),
        _ => None,
    }
}

fn uncompressed_name(rdata: &Bytes, offset: usize) -> Option<(Name, usize)> {
    decode_name(
        rdata,
        offset,
        Limits {
            max_name_pointers: 0,
            ..Limits::default()
        },
    )
    .ok()
}

fn referenced_names(
    answers: &[Record],
    accepted_answers: &[bool],
    authorities: &[Record],
    accepted_authorities: &[bool],
) -> HashSet<Vec<Vec<u8>>> {
    answers
        .iter()
        .zip(accepted_answers)
        .chain(authorities.iter().zip(accepted_authorities))
        .filter(|(_, accepted)| **accepted)
        .filter_map(|(record, _)| referenced_name(&record.value))
        .map(canonical)
        .collect()
}

fn accepted_additionals(references: &HashSet<Vec<Vec<u8>>>, additionals: &[Record]) -> Vec<bool> {
    additionals
        .iter()
        .map(|record| {
            record.class == CLASS_IN
                && references.contains(&canonical(&record.owner))
                && matches!(record.value, RecordValue::A(_) | RecordValue::Aaaa(_))
        })
        .collect()
}

struct RejectionAudit {
    records: Vec<RejectedRecord>,
    count: usize,
    limit: usize,
}

impl RejectionAudit {
    fn new(limit: usize) -> Self {
        Self {
            records: Vec::new(),
            count: 0,
            limit,
        }
    }

    fn retain(
        &mut self,
        section: Section,
        records: Vec<Record>,
        accepted: &[bool],
        default_reason: &str,
    ) -> Vec<Record> {
        let mut kept = Vec::new();
        for (index, (record, accepted)) in records
            .into_iter()
            .zip(accepted.iter().copied())
            .enumerate()
        {
            if matches!(record.value, RecordValue::Opt(_)) {
                continue;
            }
            if accepted {
                kept.push(record);
            } else {
                self.reject(
                    section,
                    index,
                    &record,
                    rejection_reason(&record, default_reason),
                );
            }
        }
        kept
    }

    fn reject(&mut self, section: Section, index: usize, record: &Record, reason: &str) {
        self.count = self.count.saturating_add(1);
        if self.records.len() < self.limit {
            self.records.push(RejectedRecord {
                section,
                index,
                owner: record.owner.to_string(),
                type_code: record.value.type_code(),
                reason: reason.to_owned(),
            });
        }
    }
}

fn rejection_reason<'a>(record: &Record, default: &'a str) -> &'a str {
    if record.class != CLASS_IN {
        "record class is not IN"
    } else {
        default
    }
}

fn referenced_name(value: &RecordValue) -> Option<&Name> {
    match value {
        RecordValue::Cname(value) | RecordValue::Ns(value) => Some(value),
        RecordValue::Mx { exchange, .. } => Some(exchange),
        RecordValue::Srv { target, .. } => Some(target),
        RecordValue::A(_)
        | RecordValue::Aaaa(_)
        | RecordValue::Caa { .. }
        | RecordValue::Ptr(_)
        | RecordValue::Soa { .. }
        | RecordValue::Txt(_)
        | RecordValue::Opt(_)
        | RecordValue::Unknown { .. } => None,
    }
}
