// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use crate::field;
use crate::layer::{FieldSchema, Schema};

use super::error::Error;
use super::eval;
use crate::registry::{FilterFieldBinding, Registry};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FrameField {
    Number,
    TimeEpoch,
    TimeNanoseconds,
    Length,
    CapturedLength,
    InterfaceId,
    LinkType,
    Direction,
    Truncated,
    LayerCount,
    Protocols,
}

/// Which occurrence of a protocol layer a path reads; absent means every layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Occurrence {
    /// 1-based, counted outermost first.
    Nth(usize),
    /// The innermost matching layer, spelled `#last` or `#-1`.
    Last,
}

/// Which elements of a list a `[*]` or `[-1]` path component reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Selector {
    All,
    Last,
}

impl Selector {
    const SPELLINGS: [(&'static str, Self); 2] = [("[*]", Self::All), ("[-1]", Self::Last)];
}

/// A list selector inside a nested path. `field::Path` has no such component,
/// so the filter keeps the path to the list, the selector, and the path walked
/// inside each selected element.
#[derive(Clone, Debug)]
pub(super) struct ListSelection {
    pub(super) selector: Selector,
    /// Rooted at a placeholder name, because `Path::get` applies components only.
    pub(super) element: Option<crate::field::Path>,
}

/// The slots are separate so `udp.stream` can never observe a TCP index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StreamTransport {
    Tcp,
    Udp,
}

#[derive(Clone, Debug)]
pub(super) enum FieldSource {
    Layer {
        read: LayerRead,
        slice: Option<ByteSlice>,
    },
    Frame(FrameField),
    Stream(StreamTransport),
}

/// How a path reads values from its protocol's layers.
#[derive(Clone, Debug)]
pub(super) enum LayerRead {
    /// Top-level fields, or a registered binding over several of them.
    Fields {
        binding: FilterFieldBinding,
        /// Empty when the schema is unknown until runtime, so fields are read by name.
        indices: Vec<usize>,
        occurrence: Option<Occurrence>,
    },
    Nested {
        protocol: crate::layer::Id,
        path: Box<crate::field::Path>,
        root_index: usize,
        occurrence: Option<Occurrence>,
    },
    /// Elements a `[*]` or `[-1]` selects from the list at `list`.
    Selected {
        protocol: crate::layer::Id,
        list: Box<crate::field::Path>,
        root_index: usize,
        selection: Box<ListSelection>,
        occurrence: Option<Occurrence>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FieldSpec {
    pub(super) kind: field::Kind,
    pub(super) derived: bool,
    /// The schema gives the field's elements named children, so they are objects rather than scalars.
    pub(super) structured: bool,
}

impl FieldSpec {
    pub(super) fn synthetic(kind: field::Kind) -> Self {
        Self {
            kind,
            derived: false,
            structured: false,
        }
    }

    fn declared(schema: &FieldSchema) -> Option<Self> {
        (schema.kind != field::Kind::Any).then_some(Self {
            kind: schema.kind,
            derived: schema.derived,
            structured: !schema.children.is_empty(),
        })
    }
}

/// A `[start:end]` suffix, in bytes. `end` is exclusive; absent means "to the end".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ByteSlice {
    pub(super) start: usize,
    pub(super) end: Option<usize>,
}

#[derive(Clone, Debug)]
pub(super) struct FieldRef {
    pub(super) source: FieldSource,
    pub(super) specs: Vec<FieldSpec>,
    pub(super) path: String,
}

impl FieldRef {
    fn new(source: FieldSource, specs: Vec<FieldSpec>, path: &str) -> Self {
        Self {
            source,
            specs,
            path: path.to_owned(),
        }
    }

    fn layer(read: LayerRead, specs: Vec<FieldSpec>, path: &str) -> Self {
        Self::new(FieldSource::Layer { read, slice: None }, specs, path)
    }

    fn read(&self) -> Option<&LayerRead> {
        match &self.source {
            FieldSource::Layer { read, .. } => Some(read),
            FieldSource::Frame(_) | FieldSource::Stream(_) => None,
        }
    }

    pub(super) fn is_flag(&self) -> bool {
        if let Some(LayerRead::Fields {
            binding: FilterFieldBinding::Bits { .. },
            ..
        }) = self.read()
        {
            return true;
        }
        !self.specs.is_empty() && self.specs.iter().all(|spec| spec.kind == field::Kind::Bool)
    }

    /// `[*]` gathers every selected element, so a projection reports them as one list.
    pub(super) fn selects_all(&self) -> bool {
        matches!(
            self.read(),
            Some(LayerRead::Selected { selection, .. }) if selection.selector == Selector::All
        )
    }

    /// Whether the values read are single list elements, whatever the schema says of the field.
    pub(super) fn reads_list_elements(&self) -> bool {
        match self.read() {
            Some(LayerRead::Nested { path, .. }) => path.to_string().ends_with(']'),
            Some(LayerRead::Selected { selection, .. }) => selection
                .element
                .as_ref()
                .is_none_or(|element| element.to_string().ends_with(']')),
            Some(LayerRead::Fields { .. }) | None => false,
        }
    }

    /// Every spec is a byte kind, so an unquoted word can only mean bytes. A slice always reads bytes.
    pub(super) fn is_byte_run(&self) -> bool {
        !self.specs.is_empty()
            && self
                .specs
                .iter()
                .all(|spec| matches!(spec.kind, field::Kind::Bytes | field::Kind::Mac))
    }
}

#[derive(Clone, Debug)]
pub(super) enum Resolved {
    Layer {
        protocol: crate::layer::Id,
        occurrence: Option<Occurrence>,
    },
    Field(FieldRef),
}

/// Occurrences are 1-based and counted outermost first, matching layer order in the packet.
/// `#last` and `#-1` select the innermost layer instead.
fn split_occurrence(path: &str, offset: usize) -> Result<(String, Option<Occurrence>), Error> {
    let Some(marker) = path.find('#') else {
        return Ok((path.to_owned(), None));
    };
    let first_dot = path.find('.').unwrap_or(path.len());
    if marker > first_dot {
        return Err(Error::Syntax {
            offset,
            message: "a layer occurrence must follow the protocol, as in `ipv4#2.source`"
                .to_owned(),
        });
    }
    let digits_start = marker.saturating_add(1);
    let end = path[digits_start..]
        .find('.')
        .map_or(path.len(), |index| digits_start.saturating_add(index));
    let digits = &path[digits_start..end];
    let occurrence = if matches!(digits, "last" | "-1") {
        Occurrence::Last
    } else {
        let number: usize = digits.parse().map_err(|_| Error::Syntax {
            offset,
            message: format!("layer occurrence `{digits}` is not a number, `last`, or `-1`"),
        })?;
        if number == 0 {
            return Err(Error::Syntax {
                offset,
                message: "layer occurrences start at 1".to_owned(),
            });
        }
        Occurrence::Nth(number)
    };
    let mut stripped = String::with_capacity(path.len());
    stripped.push_str(&path[..marker]);
    stripped.push_str(&path[end..]);
    Ok((stripped, Some(occurrence)))
}

const FRAME_FIELDS: &[(&str, FrameField)] = &[
    ("number", FrameField::Number),
    ("time_epoch", FrameField::TimeEpoch),
    ("time_nsec", FrameField::TimeNanoseconds),
    ("len", FrameField::Length),
    ("cap_len", FrameField::CapturedLength),
    ("interface_id", FrameField::InterfaceId),
    ("link_type", FrameField::LinkType),
    ("direction", FrameField::Direction),
    ("truncated", FrameField::Truncated),
    ("layer_count", FrameField::LayerCount),
    ("protocols", FrameField::Protocols),
];

const MAX_FUZZY_INPUT_LEN: usize = 64;
const MAX_SUGGESTIONS: usize = 3;
const MAX_SCHEMA_DEPTH: usize = 3;

fn frame_field(name: &str) -> Option<FrameField> {
    FRAME_FIELDS
        .iter()
        .find_map(|&(field_name, field)| (field_name == name).then_some(field))
}

fn max_edit_distance(len: usize) -> usize {
    match len {
        0 => 0,
        1..=4 => 1,
        5..=8 => 2,
        _ => 3,
    }
}

fn damerau_levenshtein_ascii_ci(input: &[char], candidate: &[char]) -> usize {
    let (m, n) = (input.len(), candidate.len());
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }
    let mut prev2 = vec![0; n + 1];
    let mut prev: Vec<usize> = (0..=n).collect();
    let mut curr = vec![0; n + 1];
    for i in 1..=m {
        curr[0] = i;
        for j in 1..=n {
            let cost = usize::from(input[i - 1] != candidate[j - 1]);
            let mut best = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
            if i > 1
                && j > 1
                && input[i - 1] == candidate[j - 2]
                && input[i - 2] == candidate[j - 1]
            {
                best = best.min(prev2[j - 2] + 1);
            }
            curr[j] = best;
        }
        std::mem::swap(&mut prev2, &mut prev);
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[n]
}

fn rank_suggestions(
    input: &str,
    candidates: impl IntoIterator<Item = (String, String)>,
) -> Vec<String> {
    let input_chars: Vec<char> = input.chars().map(|ch| ch.to_ascii_lowercase()).collect();
    let input_len = input_chars.len();
    if input_len == 0 || input_len > MAX_FUZZY_INPUT_LEN {
        return Vec::new();
    }
    let max_distance = max_edit_distance(input_len);
    let mut scored: Vec<(usize, String)> = Vec::new();
    for (key, display) in candidates {
        let key_chars: Vec<char> = key.chars().map(|ch| ch.to_ascii_lowercase()).collect();
        if input_len.abs_diff(key_chars.len()) > max_distance {
            continue;
        }
        let distance = damerau_levenshtein_ascii_ci(&input_chars, &key_chars);
        if distance <= max_distance {
            scored.push((distance, display));
        }
    }
    scored.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    let mut suggestions = Vec::with_capacity(MAX_SUGGESTIONS);
    for (_, display) in scored {
        if !suggestions.contains(&display) {
            suggestions.push(display);
            if suggestions.len() == MAX_SUGGESTIONS {
                break;
            }
        }
    }
    suggestions
}

fn collect_schema_children(
    protocol: crate::layer::Id,
    prefix: &str,
    children: &[FieldSchema],
    depth: usize,
    out: &mut Vec<(String, String)>,
) {
    if depth >= MAX_SCHEMA_DEPTH {
        return;
    }
    for child in children {
        let key = format!("{prefix}.{}", child.name);
        let display = format!("{protocol}.{key}");
        out.push((key.clone(), display));
        for &alias in child.aliases {
            let alias_key = format!("{prefix}.{alias}");
            let alias_display = format!("{protocol}.{alias_key}");
            out.push((alias_key, alias_display));
        }
        if !child.children.is_empty() {
            let next_prefix = if child.kind == field::Kind::List {
                format!("{key}[*]")
            } else {
                key
            };
            collect_schema_children(protocol, &next_prefix, child.children, depth + 1, out);
        }
    }
}

fn suggest_for_known_protocol(
    protocol: crate::layer::Id,
    schema: &Schema,
    tail: &str,
    registry: &Registry,
) -> Vec<String> {
    let mut candidates = Vec::new();
    for (filter_path, binding) in registry.filter_fields() {
        if *binding.protocol() == protocol {
            let key = filter_path
                .split_once('.')
                .map_or(filter_path, |(_, suffix)| suffix);
            candidates.push((key.to_owned(), filter_path.to_owned()));
        }
    }
    for field_schema in schema.fields {
        candidates.push((
            field_schema.name.to_owned(),
            format!("{protocol}.{}", field_schema.name),
        ));
        for &alias in field_schema.aliases {
            candidates.push((alias.to_owned(), format!("{protocol}.{alias}")));
        }
        if !field_schema.children.is_empty() {
            let prefix = if field_schema.kind == field::Kind::List {
                format!("{}[*]", field_schema.name)
            } else {
                field_schema.name.to_owned()
            };
            collect_schema_children(protocol, &prefix, field_schema.children, 1, &mut candidates);
        }
    }
    if matches!(protocol.as_str(), "tcp" | "udp") {
        candidates.push(("stream".to_owned(), format!("{protocol}.stream")));
    }
    rank_suggestions(tail, candidates)
}

fn suggest_for_unknown_or_bare(stripped: &str, registry: &Registry) -> Vec<String> {
    let mut candidates = Vec::new();
    for protocol in registry.protocols() {
        let name = protocol.as_str().to_owned();
        candidates.push((name.clone(), name));
    }
    candidates.push(("frame".to_owned(), "frame".to_owned()));
    for (filter_path, _) in registry.filter_fields() {
        let name = filter_path.to_owned();
        candidates.push((name.clone(), name));
    }
    rank_suggestions(stripped, candidates)
}

fn suggest_for_frame(tail: &str) -> Vec<String> {
    rank_suggestions(
        tail,
        FRAME_FIELDS
            .iter()
            .map(|&(name, _)| (name.to_owned(), format!("frame.{name}"))),
    )
}

fn binding_specs(
    registry: &Registry,
    binding: &FilterFieldBinding,
    path: &str,
) -> Result<(Vec<FieldSpec>, Vec<usize>), Error> {
    let Some(schema) = registry.schema(binding.protocol().as_str()) else {
        // Decode-only schemas are unknown until runtime; defer static type checks.
        return Ok((Vec::new(), Vec::new()));
    };
    let specs: Vec<FieldSpec> = binding
        .fields()
        .iter()
        .map(|field| {
            schema
                .fields
                .iter()
                .find(|entry| entry.name == *field)
                .ok_or_else(|| Error::UnresolvableProtocol {
                    path: path.to_owned(),
                    protocol: *binding.protocol(),
                })
                .map(FieldSpec::declared)
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .collect();
    let indices = binding
        .fields()
        .iter()
        .map(|field| schema.field_index(field))
        .collect::<Option<Vec<_>>>()
        .unwrap_or_default();
    Ok((specs, indices))
}

/// The first list selector in `text`, with the text before and after it.
fn find_selector(text: &str) -> Option<(&str, Selector, &str)> {
    Selector::SPELLINGS
        .iter()
        .filter_map(|(spelling, selector)| {
            text.find(spelling)
                .map(|start| (start, spelling.len(), *selector))
        })
        .min_by_key(|(start, ..)| *start)
        .map(|(start, length, selector)| (&text[..start], selector, &text[start + length..]))
}

type Selection<'a> = (crate::field::Path, ListSelection, &'a FieldSchema);

/// Types a path holding `[*]` or `[-1]` by checking it with a literal `[0]` in its place.
/// `None` means the path holds no selector.
fn resolve_selection<'a>(
    tail: &str,
    schema: &'a Schema,
    path: &str,
    offset: usize,
    unknown: impl Fn() -> Error,
) -> Result<Option<Selection<'a>>, Error> {
    let Some((before, selector, after)) = find_selector(tail) else {
        return Ok(None);
    };
    let syntax = |message: String| Error::Syntax { offset, message };
    if find_selector(after).is_some() {
        return Err(syntax(format!(
            "`{path}` has more than one list selector; a path takes one `[*]` or `[-1]`"
        )));
    }
    let list = before
        .parse::<crate::field::Path>()
        .map_err(|_| unknown())?;
    let declared = list.schema(schema).ok_or_else(&unknown)?;
    if !matches!(declared.kind, field::Kind::List | field::Kind::Any) || before.ends_with(']') {
        return Err(syntax(format!(
            "`{path}` selects list elements, but `{before}` is not a list"
        )));
    }
    let element = format!("{before}[0]{after}")
        .parse::<crate::field::Path>()
        .map_err(|_| unknown())?
        .schema(schema)
        .ok_or_else(&unknown)?;
    let within = if after.is_empty() {
        None
    } else {
        Some(
            format!("_{after}")
                .parse::<crate::field::Path>()
                .map_err(|_| unknown())?,
        )
    };
    Ok(Some((
        list,
        ListSelection {
            selector,
            element: within,
        },
        element,
    )))
}

pub(super) fn resolve(path: &str, registry: &Registry, offset: usize) -> Result<Resolved, Error> {
    let (stripped, occurrence) = split_occurrence(path, offset)?;
    let unknown_bare = || Error::UnknownField {
        offset,
        path: path.to_owned(),
        suggestions: suggest_for_unknown_or_bare(&stripped, registry),
        protocol: None,
    };
    if let Some(resolved) = resolve_synthetic(&stripped, path, occurrence, offset)? {
        return Ok(resolved);
    }

    if let Some(binding) = registry.filter_field(&stripped) {
        let (specs, indices) = binding_specs(registry, binding, path)?;
        return Ok(Resolved::Field(FieldRef::layer(
            LayerRead::Fields {
                binding: binding.clone(),
                indices,
                occurrence,
            },
            specs,
            path,
        )));
    }

    if let Some((head, tail)) = stripped.split_once('.') {
        let protocol = registry.protocol_named(head).ok_or_else(unknown_bare)?;
        let schema =
            registry
                .schema(protocol.as_str())
                .ok_or_else(|| Error::UnresolvableProtocol {
                    path: path.to_owned(),
                    protocol,
                })?;
        let unknown_field = || Error::UnknownField {
            offset,
            path: path.to_owned(),
            suggestions: suggest_for_known_protocol(protocol, schema, tail, registry),
            protocol: Some(protocol),
        };
        if let Some((list, selection, declared)) =
            resolve_selection(tail, schema, path, offset, unknown_field)?
        {
            let root_index = schema.field_index(list.root()).ok_or_else(unknown_field)?;
            return Ok(Resolved::Field(FieldRef::layer(
                LayerRead::Selected {
                    protocol,
                    list: Box::new(list),
                    root_index,
                    selection: Box::new(selection),
                    occurrence,
                },
                FieldSpec::declared(declared).into_iter().collect(),
                path,
            )));
        }
        let nested = tail
            .parse::<crate::field::Path>()
            .map_err(|_| unknown_field())?;
        let declared = nested.schema(schema).ok_or_else(unknown_field)?;
        if nested.is_nested() {
            let root_index = schema
                .field_index(nested.root())
                .ok_or_else(unknown_field)?;
            return Ok(Resolved::Field(FieldRef::layer(
                LayerRead::Nested {
                    protocol,
                    path: Box::new(nested),
                    root_index,
                    occurrence,
                },
                FieldSpec::declared(declared).into_iter().collect(),
                path,
            )));
        }
        return Ok(Resolved::Field(FieldRef::layer(
            LayerRead::Fields {
                binding: FilterFieldBinding::Direct {
                    protocol,
                    field: declared.name,
                },
                indices: schema.field_index(declared.name).into_iter().collect(),
                occurrence,
            },
            FieldSpec::declared(declared).into_iter().collect(),
            path,
        )));
    }

    if find_selector(&stripped).is_some() {
        return Err(Error::Syntax {
            offset,
            message: format!("`{path}` selects list elements, but a protocol is not a list"),
        });
    }
    let protocol = registry
        .protocol_named(&stripped)
        .ok_or_else(unknown_bare)?;
    Ok(Resolved::Layer {
        protocol,
        occurrence,
    })
}

fn resolve_synthetic(
    stripped: &str,
    path: &str,
    occurrence: Option<Occurrence>,
    offset: usize,
) -> Result<Option<Resolved>, Error> {
    let Some((head, tail)) = stripped.split_once('.') else {
        return Ok(None);
    };
    let reject_occurrence = |synthetic: &str| {
        occurrence.map_or(Ok(()), |_| {
            Err(Error::Syntax {
                offset,
                message: format!(
                    "`{synthetic}` is not a protocol layer, so it has no occurrences to select"
                ),
            })
        })
    };
    if head.eq_ignore_ascii_case("frame") {
        let field = frame_field(tail).ok_or_else(|| Error::UnknownField {
            offset,
            path: path.to_owned(),
            suggestions: suggest_for_frame(tail),
            protocol: None,
        })?;
        reject_occurrence(head)?;
        let kind = match field {
            FrameField::TimeEpoch => field::Kind::Signed,
            FrameField::Direction => field::Kind::Text,
            FrameField::Truncated => field::Kind::Bool,
            FrameField::Protocols => field::Kind::List,
            _ => field::Kind::Unsigned,
        };
        return Ok(Some(Resolved::Field(FieldRef::new(
            FieldSource::Frame(field),
            vec![FieldSpec::synthetic(kind)],
            path,
        ))));
    }
    if tail != "stream" || !(head.eq_ignore_ascii_case("tcp") || head.eq_ignore_ascii_case("udp")) {
        return Ok(None);
    }
    reject_occurrence(stripped)?;
    let transport = if head.eq_ignore_ascii_case("tcp") {
        StreamTransport::Tcp
    } else {
        StreamTransport::Udp
    };
    Ok(Some(Resolved::Field(FieldRef::new(
        FieldSource::Stream(transport),
        vec![FieldSpec::synthetic(field::Kind::Unsigned)],
        path,
    ))))
}

pub(super) fn attach_slice(
    field: &mut FieldRef,
    contents: &str,
    offset: usize,
) -> Result<(), Error> {
    let syntax = |message: String| Error::Syntax { offset, message };
    let bound = |text: &str| -> Result<usize, Error> {
        text.trim()
            .parse::<usize>()
            .map_err(|_| syntax(format!("byte slice bound `{text}` is not a number")))
    };
    let slice = match contents.split_once(':') {
        None => {
            let start = bound(contents)?;
            let end = start.checked_add(1).ok_or_else(|| {
                syntax(format!(
                    "byte slice index {start} has no representable exclusive end"
                ))
            })?;
            ByteSlice {
                start,
                end: Some(end),
            }
        }
        Some((start, end)) => {
            let start = if start.trim().is_empty() {
                0
            } else {
                bound(start)?
            };
            let end = if end.trim().is_empty() {
                None
            } else {
                Some(bound(end)?)
            };
            ByteSlice { start, end }
        }
    };
    if let Some(end) = slice.end
        && end < slice.start
    {
        return Err(syntax(format!(
            "byte slice end {end} precedes start {}",
            slice.start
        )));
    }
    let unsliceable = || Error::UnsliceableField {
        offset,
        path: field.path.clone(),
    };
    let FieldSource::Layer {
        slice: attached, ..
    } = &mut field.source
    else {
        return Err(unsliceable());
    };
    if !field.specs.is_empty()
        && !field
            .specs
            .iter()
            .any(|spec| eval::byte_addressable(spec.kind))
    {
        return Err(unsliceable());
    }
    *attached = Some(slice);
    field.specs = vec![FieldSpec::synthetic(field::Kind::Bytes)];
    field.path = format!("{}[{contents}]", field.path);
    Ok(())
}
