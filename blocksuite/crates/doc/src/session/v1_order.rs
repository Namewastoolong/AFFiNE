//! Map creation order from the Yjs V1 dependency walk.

use std::collections::{BTreeMap, HashMap, VecDeque};

use y_octo::{
    Any, CrdtReader, Id, JwstCodecError, JwstCodecResult, RawDecoder, StateVector, TypeIdentity,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum MapParent {
    Root(Box<str>),
    Item(Id),
}

#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum CompactParent {
    Root { start: usize, len: usize },
    Item(Id),
}

type CompactEntry = (CompactParent, usize, usize);
type Clients = BTreeMap<u64, VecDeque<WireHeader>>;

#[derive(Default)]
pub(super) struct ScannedUpdate {
    headers: Pending,
    map_count: usize,
}

#[derive(Default)]
struct Pending {
    clients: Clients,
    arena: String,
    entries: WireEntries,
}

#[derive(Default)]
struct WireEntries {
    parents: Vec<CompactEntry>,
    deps: Vec<Id>,
}

impl WireEntries {
    fn copy_header(
        &mut self,
        header: &mut WireHeader,
        source: &Self,
        source_keys: &str,
        keys: &mut String,
    ) {
        header.parent_entry = source
            .parent(header)
            .and_then(|entry| copy_entry(entry, source_keys, keys))
            .map_or(usize::MAX, |entry| self.push_parent(entry));
        let start = self.deps.len();
        self.deps.extend_from_slice(source.dependencies(header));
        header.set_dep_start(start);
    }

    fn parent(&self, header: &WireHeader) -> Option<CompactEntry> {
        self.parents.get(header.parent_entry).copied()
    }

    fn push_parent(&mut self, entry: CompactEntry) -> usize {
        let index = self.parents.len();
        self.parents.push(entry);
        index
    }

    fn dependencies(&self, header: &WireHeader) -> &[Id] {
        let start = header.dep_start();
        &self.deps[start..start + (header.dep_flags & 3)]
    }
}

impl Pending {
    #[cold]
    #[inline(never)]
    fn compact(&mut self) {
        let source_keys = std::mem::take(&mut self.arena);
        let source = std::mem::take(&mut self.entries);
        for queue in self.clients.values_mut() {
            for header in queue {
                self.entries
                    .copy_header(header, &source, &source_keys, &mut self.arena);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn save_stack(
        &mut self,
        stack: &mut Vec<WireHeader>,
        clients: &mut Clients,
        entries: &WireEntries,
        keys: &str,
    ) {
        for mut header in stack.drain(..).rev() {
            let queue = self.clients.entry(header.id.client).or_insert_with(|| {
                let mut queue = clients.remove(&header.id.client).unwrap_or_default();
                for item in &mut queue {
                    self.entries
                        .copy_header(item, entries, keys, &mut self.arena);
                }
                queue
            });
            self.entries
                .copy_header(&mut header, entries, keys, &mut self.arena);
            queue.push_front(header);
        }
    }
}

#[derive(Default)]
pub(super) struct V1Order {
    pending: Pending,
    missing: StateVector,
    map_seq: HashMap<Id, u64>,
    batch_arena: String,
    batch_entries: Vec<(CompactEntry, u64)>,
    next_seq: u64,
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
struct WireHeader {
    id: Id,
    end: u64,
    parent_entry: usize,
    dep_flags: usize,
}

impl WireHeader {
    const ORIGIN_IS_DEP0: usize = 4;
    const SKIP: usize = 8;
    const MAP: usize = 16;

    fn dep_start(&self) -> usize {
        self.dep_flags >> 5
    }

    fn set_dep_start(&mut self, start: usize) {
        // Each Id takes at least 16 bytes. A Vec takes at most isize::MAX bytes.
        self.dep_flags = (start << 5) | (self.dep_flags & 31);
    }

    fn clear_origin(&mut self) {
        if self.dep_flags & Self::ORIGIN_IS_DEP0 != 0 {
            self.set_dep_start(self.dep_start() + 1);
            self.dep_flags = (self.dep_flags & !Self::ORIGIN_IS_DEP0) - 1;
        }
    }

    fn is_skip(&self) -> bool {
        self.dep_flags & Self::SKIP != 0
    }

    fn is_map(&self) -> bool {
        self.dep_flags & Self::MAP != 0
    }
}

#[cold]
#[inline(never)]
fn copy_entry(
    (parent, start, len): CompactEntry,
    source: &str,
    target: &mut String,
) -> Option<CompactEntry> {
    let key = source.get(start..start + len)?;
    let parent = match parent {
        CompactParent::Item(_) => parent,
        CompactParent::Root { start, len } => {
            let root = source.get(start..start + len)?;
            let start = target.len();
            target.push_str(root);
            CompactParent::Root { start, len }
        }
    };
    let start = target.len();
    target.push_str(key);
    Some((parent, start, len))
}

impl V1Order {
    pub(super) fn has_pending(&self) -> bool {
        !self.pending.clients.is_empty()
    }

    pub(super) fn rank_new(
        &mut self,
        parent: &MapParent,
        entries: &mut [(String, TypeIdentity)],
        local_client: u64,
    ) {
        if entries.len() < 2 {
            if let [(_, TypeIdentity::Item(id))] = entries {
                self.record(*id);
            }
            return;
        }

        // Remote maps already have a sequence. Local writes use their item clocks.
        let mut matched: Vec<_> = self
            .batch_entries
            .iter()
            .filter_map(|&((candidate, start, len), seq)| {
                let matches = match (candidate, parent) {
                    (CompactParent::Item(a), MapParent::Item(b)) => a == *b,
                    (CompactParent::Root { start, len }, MapParent::Root(name)) => {
                        self.batch_arena.get(start..start + len) == Some(name.as_ref())
                    }
                    _ => false,
                };
                if matches {
                    Some((self.batch_arena.get(start..start + len)?, seq))
                } else {
                    None
                }
            })
            .collect();
        let mut gap = 1;
        while gap < matched.len() / 3 {
            gap = gap * 3 + 1;
        }
        while gap > 0 {
            for index in gap..matched.len() {
                let entry = matched[index];
                let mut slot = index;
                while slot >= gap && matched[slot - gap] > entry {
                    matched[slot] = matched[slot - gap];
                    slot -= gap;
                }
                matched[slot] = entry;
            }
            gap /= 3;
        }
        let mut write = 0;
        for read in 0..matched.len() {
            if write == 0 || matched[read].0 != matched[write - 1].0 {
                matched[write] = matched[read];
                write += 1;
            }
        }
        matched.truncate(write);

        let rank = |(key, identity): &(String, TypeIdentity)| match identity {
            TypeIdentity::Item(id) => {
                let mut candidates = matched.as_slice();
                let mut seq = None;
                while !candidates.is_empty() {
                    let middle = candidates.len() / 2;
                    let entry = candidates[middle];
                    match key.as_str().cmp(entry.0) {
                        std::cmp::Ordering::Less => candidates = &candidates[..middle],
                        std::cmp::Ordering::Greater => candidates = &candidates[middle + 1..],
                        std::cmp::Ordering::Equal => {
                            seq = Some(entry.1);
                            break;
                        }
                    }
                }
                (
                    seq.or_else(|| self.map_seq.get(id).copied())
                        .unwrap_or(u64::MAX),
                    id.client == local_client,
                    id.clock,
                    id.client,
                )
            }
            TypeIdentity::Root(_) => (u64::MAX, false, u64::MAX, u64::MAX),
        };
        entries.sort_unstable_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.0.cmp(&b.0)));
        for (_, identity) in entries {
            if let TypeIdentity::Item(id) = identity {
                self.record(*id);
            }
        }
    }

    fn record(&mut self, id: Id) {
        self.map_seq.entry(id).or_insert_with(|| {
            let seq = self.next_seq;
            self.next_seq += 1;
            seq
        });
    }

    pub(super) fn clear_batch(&mut self) {
        self.batch_entries.clear();
        self.batch_arena.clear();
        if self.batch_arena.capacity() > 64 * 1024 {
            self.batch_arena.shrink_to(0);
        }
        if self.batch_entries.capacity() > 4096 {
            self.batch_entries.shrink_to(0);
        }
    }

    pub(super) fn ingest_remote_v1(
        &mut self,
        incoming: ScannedUpdate,
        mut state: StateVector,
        post_state: &StateVector,
    ) {
        self.clear_batch();
        self.map_seq.reserve(incoming.map_count);
        let mut incoming = incoming.headers;
        self.batch_arena = std::mem::take(&mut incoming.arena);
        let previous = std::mem::take(&mut self.pending);
        let mut blocked = Pending {
            clients: Clients::new(),
            ..previous
        };
        let mut missing = StateVector::default();
        self.integrate(
            incoming,
            &mut state,
            post_state,
            false,
            &mut blocked,
            &mut missing,
        );

        // Yjs applies the incoming structs before retrying the previous pending update.
        let mut retry = self
            .missing
            .iter()
            .any(|(client, clock)| *clock < state.get(client));
        missing.merge_with(&self.missing);
        let mut trimmed = false;
        for (client, mut queue) in previous.clients {
            if let Some(incoming) = blocked.clients.remove(&client) {
                queue.extend(incoming);
                queue.make_contiguous().sort_unstable_by_key(|header| {
                    (header.id.clock, std::cmp::Reverse(header.end))
                });
                let mut end = 0;
                queue.retain_mut(|header| {
                    if header.is_skip() || header.end <= end {
                        trimmed = true;
                        return false;
                    }
                    if header.id.clock < end {
                        // The uncovered suffix starts after an item from the same client.
                        header.id.clock = end;
                        header.clear_origin();
                        header.parent_entry = usize::MAX;
                        trimmed = true;
                    }
                    end = header.end;
                    true
                });
            }
            if !queue.is_empty() {
                blocked.clients.insert(client, queue);
            }
        }

        retry |= !blocked.clients.is_empty()
            && missing
                .iter()
                .any(|(client, clock)| *clock < post_state.get(client));
        if retry {
            let incoming = std::mem::take(&mut blocked);
            missing.clear();
            self.integrate(
                incoming,
                &mut state,
                post_state,
                true,
                &mut blocked,
                &mut missing,
            );
        } else if trimmed {
            blocked.compact();
        }
        if blocked.clients.is_empty() {
            blocked = Pending::default();
        }
        self.pending = blocked;
        self.missing = missing;
    }

    fn integrate(
        &mut self,
        incoming: Pending,
        state: &mut StateVector,
        post_state: &StateVector,
        allow_post_catchup: bool,
        blocked: &mut Pending,
        missing: &mut StateVector,
    ) {
        let Pending {
            mut clients,
            arena,
            entries,
        } = incoming;
        let prev_arena = allow_post_catchup.then_some(arena.as_str());
        let mut stack: Vec<WireHeader> = Vec::new();
        let mut dependency = None;
        while let Some(header) = dependency.take().or_else(|| stack.pop()).or_else(|| {
            while let Some(mut entry) = clients.last_entry() {
                if let Some(header) = entry.get_mut().pop_front() {
                    return Some(header);
                }
                entry.remove();
            }
            None
        }) {
            let id = header.id;
            let mut clock = state.get(&id.client);
            if header.is_skip() {
                continue;
            }
            let limit = post_state.get(&id.client);
            if id.clock >= limit {
                stack.push(header);
                missing.set_min(id.client, limit);
                let source = prev_arena.unwrap_or(&self.batch_arena);
                blocked.save_stack(&mut stack, &mut clients, &entries, source);
                continue;
            }
            if id.clock > clock && allow_post_catchup && id.clock <= limit {
                state.set_max(id.client, id.clock);
                clock = id.clock;
            }

            let (missing_client, missing_clock) = if id.clock > clock {
                (id.client, id.clock - 1)
            } else if let Some(client) = entries.dependencies(&header).iter().find_map(|dep| {
                if dep.clock < state.get(&dep.client) {
                    return None;
                }
                let has_earlier = clients
                    .get(&dep.client)
                    .and_then(VecDeque::front)
                    .is_some_and(|next| next.id.clock <= dep.clock)
                    || stack.iter().any(|queued| {
                        queued.id.client == dep.client && queued.id.clock <= dep.clock
                    });
                if !has_earlier
                    && allow_post_catchup
                    && dep.clock < post_state.get(&dep.client)
                    && !blocked.clients.contains_key(&dep.client)
                {
                    state.set_max(dep.client, dep.clock + 1);
                    return None;
                }
                Some(dep.client)
            }) {
                dependency = clients.get_mut(&client).and_then(VecDeque::pop_front);
                if dependency.is_some() {
                    stack.push(header);
                    continue;
                }
                (client, state.get(&client))
            } else {
                if id.clock == clock {
                    let entry = entries.parent(&header).and_then(|entry| match prev_arena {
                        Some(source) => copy_entry(entry, source, &mut self.batch_arena),
                        None => Some(entry),
                    });
                    if let Some(entry) = entry {
                        self.batch_entries.push((entry, self.next_seq));
                        self.next_seq += 1;
                    }
                    if header.is_map() {
                        self.record(id);
                    }
                }
                if header.end > limit {
                    state.set_max(id.client, limit);
                    let mut suffix = header;
                    suffix.id.clock = limit;
                    suffix.dep_flags = 0;
                    suffix.parent_entry = usize::MAX;
                    stack.push(suffix);
                    missing.set_min(id.client, limit);
                    let source = prev_arena.unwrap_or(&self.batch_arena);
                    blocked.save_stack(&mut stack, &mut clients, &entries, source);
                    continue;
                }
                state.set_max(id.client, header.end);
                continue;
            };

            stack.push(header);
            missing.set_min(missing_client, missing_clock);
            let source = prev_arena.unwrap_or(&self.batch_arena);
            blocked.save_stack(&mut stack, &mut clients, &entries, source);
        }
    }
}

#[cfg(test)]
pub(super) fn scan_update(bytes: &[u8]) -> JwstCodecResult<ScannedUpdate> {
    Ok(scan_for_remote_apply(bytes, true)?.expect("Collection is required"))
}

pub(super) fn scan_for_remote_apply(
    bytes: &[u8],
    mut collect: bool,
) -> JwstCodecResult<Option<ScannedUpdate>> {
    let mut reader = RawDecoder::new(bytes);
    let mut update = ScannedUpdate::default();
    let mut seen_any_struct = false;
    let mut cap_budget = bytes.len();
    let mut last_root = None;
    for _ in 0..reader.read_var_u64()? {
        let count = reader.read_var_u64()?;
        let client = reader.read_var_u64()?;
        let mut clock = reader.read_var_u64()?;
        let mut queue = if collect {
            match update.headers.clients.remove(&client) {
                Some(queue) => queue,
                None => new_queue(count, &mut cap_budget)?,
            }
        } else {
            VecDeque::new()
        };
        for _ in 0..count {
            let info = reader.read_info()?;
            let tag = info & 0x1f;
            let mut origin = None;
            let mut right_origin = None;
            let mut parent_id = None;
            let mut root = None;
            let mut key = None;
            let (len, is_map) = if matches!(tag, 0 | 10) {
                (reader.read_var_u64()?, false)
            } else {
                if info & 0x80 != 0 {
                    origin = Some(reader.read_item_id()?);
                }
                if info & 0x40 != 0 {
                    right_origin = Some(reader.read_item_id()?);
                }
                if info & 0xc0 == 0 {
                    let is_key = info & 0x20 != 0;
                    if reader.read_var_u64()? == 1 {
                        let bytes = read_buffer(&mut reader)?;
                        if is_key {
                            root = Some(validate_key(bytes)?);
                        }
                    } else {
                        parent_id = Some(reader.read_item_id()?);
                    }
                    if is_key {
                        key = Some(validate_key(read_buffer(&mut reader)?)?);
                    }
                }
                skip_content(&mut reader, tag)?
            };
            let end = clock
                .checked_add(len)
                .ok_or_else(|| invalid("V1 struct clock overflow"))?;
            if !collect && (is_map || key.is_some()) {
                if seen_any_struct {
                    return scan_for_remote_apply(bytes, true);
                }
                collect = true;
                queue = new_queue(count, &mut cap_budget)?;
            }
            if collect {
                let Pending { arena, entries, .. } = &mut update.headers;
                let mut parent_entry = usize::MAX;
                if let Some(key) = key {
                    let parent = if let Some(root) = root {
                        let start = match last_root {
                            Some((name, start)) if name == root => start,
                            _ => {
                                let start = arena.len();
                                arena.push_str(root);
                                last_root = Some((root, start));
                                start
                            }
                        };
                        CompactParent::Root {
                            start,
                            len: root.len(),
                        }
                    } else if let Some(id) = parent_id {
                        CompactParent::Item(id)
                    } else {
                        return Err(invalid("Missing V1 map parent"));
                    };
                    parent_entry = entries.push_parent((parent, arena.len(), key.len()));
                    arena.push_str(key);
                }
                let mut header = WireHeader {
                    id: Id::new(client, clock),
                    end,
                    parent_entry,
                    dep_flags: 0,
                };
                let start = entries.deps.len();
                for dep in [origin, right_origin, parent_id].into_iter().flatten() {
                    if dep.client != client {
                        entries.deps.push(dep);
                    }
                }
                header.dep_flags = entries.deps.len() - start;
                if origin.is_some_and(|id| id.client != client) {
                    header.dep_flags |= WireHeader::ORIGIN_IS_DEP0;
                }
                if tag == 10 {
                    header.dep_flags |= WireHeader::SKIP;
                }
                if is_map {
                    header.dep_flags |= WireHeader::MAP;
                    update.map_count += 1;
                }
                header.set_dep_start(start);
                queue.push_back(header);
            }
            seen_any_struct = true;
            clock = end;
        }
        if !queue.is_empty() {
            update.headers.clients.insert(client, queue);
        }
    }
    for _ in 0..reader.read_var_u64()? {
        reader.read_var_u64()?;
        for _ in 0..reader.read_var_u64()? {
            reader.read_var_u64()?;
            reader.read_var_u64()?;
        }
    }
    Ok(collect.then_some(update))
}

fn new_queue(count: u64, cap_budget: &mut usize) -> JwstCodecResult<VecDeque<WireHeader>> {
    // Each struct uses at least one byte in the update.
    let cap = usize::try_from(count).unwrap_or(0).min(*cap_budget);
    *cap_budget -= cap;
    let mut queue = VecDeque::new();
    queue
        .try_reserve_exact(cap)
        .map_err(|_| invalid("V1 header capacity exceeds limit"))?;
    Ok(queue)
}

fn validate_key(bytes: &[u8]) -> JwstCodecResult<&str> {
    std::str::from_utf8(bytes).map_err(|_| invalid("Invalid V1 map key"))
}

fn invalid(message: &str) -> JwstCodecError {
    JwstCodecError::IncompleteDocument(message.into())
}

fn read_buffer<'a>(reader: &mut RawDecoder<'a>) -> JwstCodecResult<&'a [u8]> {
    let len = usize::try_from(reader.read_var_u64()?).map_err(|_| invalid("V1 buffer too long"))?;
    let (bytes, tail) = reader
        .clone()
        .drain()
        .split_at_checked(len)
        .ok_or_else(|| invalid("Truncated V1 buffer"))?;
    *reader = RawDecoder::new(tail);
    Ok(bytes)
}

fn skip_content(reader: &mut RawDecoder<'_>, tag: u8) -> JwstCodecResult<(u64, bool)> {
    let len = match tag {
        1 => reader.read_var_u64()?,
        2 | 8 => {
            let len = reader.read_var_u64()?;
            for _ in 0..len {
                if tag == 2 {
                    read_buffer(reader)?;
                } else {
                    skip_any(reader)?;
                }
            }
            len
        }
        3 | 5 | 6 | 9 => {
            read_buffer(reader)?;
            if tag == 6 {
                read_buffer(reader)?;
            } else if tag == 9 {
                skip_any(reader)?;
            }
            1
        }
        4 => {
            let bytes = read_buffer(reader)?;
            if bytes.is_ascii() {
                bytes.len() as u64
            } else {
                std::str::from_utf8(bytes)
                    .map_err(|_| invalid("Invalid V1 text"))?
                    .encode_utf16()
                    .count() as u64
            }
        }
        7 => {
            let kind = reader.read_var_u64()?;
            if matches!(kind, 3 | 5) {
                read_buffer(reader)?;
            }
            return Ok((1, kind == 1));
        }
        _ => return Err(invalid("Invalid V1 content tag")),
    };
    Ok((len, false))
}

fn skip_any(reader: &mut RawDecoder<'_>) -> JwstCodecResult<()> {
    // The document decoder applies the same depth limit.
    let mut open = [(0, false); Any::DEFAULT_MAX_DEPTH + 1];
    open[0] = (1, false);
    let mut depth = 1;
    while depth > 0 {
        let (remaining, object) = &mut open[depth - 1];
        if *remaining == 0 {
            depth -= 1;
            continue;
        }
        *remaining -= 1;
        if *object {
            read_buffer(reader)?;
        }
        match reader.read_u8()? {
            127 | 126 | 121 | 120 => {}
            125 => {
                reader.read_var_i32()?;
            }
            124 => {
                reader.read_f32_be()?;
            }
            123 => {
                reader.read_f64_be()?;
            }
            122 => {
                reader.read_i64_be()?;
            }
            119 | 116 => {
                read_buffer(reader)?;
            }
            tag @ (118 | 117) => {
                let count = reader.read_var_u64()?;
                if count != 0 {
                    let slot = open
                        .get_mut(depth)
                        .ok_or_else(|| invalid("V1 Any depth exceeds limit"))?;
                    *slot = (count, tag == 118);
                    depth += 1;
                }
            }
            _ => return Err(invalid("Invalid V1 Any tag")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root_map(bytes: &mut Vec<u8>, root: &str, key: &str) {
        bytes.extend([0x27, 1, root.len() as u8]);
        bytes.extend(root.as_bytes());
        bytes.push(key.len() as u8);
        bytes.extend(key.as_bytes());
        bytes.push(1);
    }

    #[test]
    fn wire_header_fits_in_40_bytes() {
        assert!(std::mem::size_of::<WireHeader>() <= 40);
    }

    #[test]
    fn lazy_scan_collects_maps_at_each_position_and_validates_text() -> JwstCodecResult<()> {
        let text = [4, 1, 1, b't', 1, b'x'];
        for map_position in [Some(0), Some(1), None] {
            let mut bytes = vec![1, 2, 1, 0];
            for index in 0..2 {
                if Some(index) == map_position {
                    root_map(&mut bytes, "blocks", "first");
                } else {
                    bytes.extend(text);
                }
            }
            bytes.push(0);
            let eager = scan_update(&bytes)?;
            let lazy = scan_for_remote_apply(&bytes, false)?;
            if map_position.is_some() {
                let lazy = lazy.expect("Expected map headers");
                assert_eq!(lazy.map_count, eager.map_count);
                assert_eq!(lazy.headers.clients, eager.headers.clients);
                assert_eq!(lazy.headers.arena, eager.headers.arena);
                assert_eq!(lazy.headers.entries.parents, eager.headers.entries.parents);
                assert_eq!(lazy.headers.entries.deps, eager.headers.entries.deps);
            } else {
                assert!(lazy.is_none());
            }

            for end in 0..bytes.len() {
                assert!(
                    scan_for_remote_apply(&bytes[..end], false).is_err(),
                    "prefix {end}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn huge_client_counts_share_one_capacity_budget() -> JwstCodecResult<()> {
        let mut budget = 250;
        for expected in [200, 50, 0] {
            assert_eq!(new_queue(200, &mut budget)?.capacity(), expected);
        }

        let mut bytes = vec![0xe8, 7];
        for _ in 0..1000 {
            bytes.extend([255; 9]);
            bytes.extend([1, 1, 0, 0, 1]);
        }
        bytes.push(0);
        assert!(scan_for_remote_apply(&bytes, false).is_err());
        assert!(scan_update(&bytes).is_err());
        Ok(())
    }

    #[test]
    fn pending_overlap_preserves_right_origin_and_parent_through_compaction() -> JwstCodecResult<()>
    {
        for (links, expected) in [
            (&[0xc4, 1, 0, 3, 0][..], Id::new(3, 0)),
            (&[0xc4, 2, 0, 3, 0][..], Id::new(3, 0)),
            (&[0x44, 3, 0][..], Id::new(3, 0)),
            (&[4, 0, 3, 0][..], Id::new(3, 0)),
        ] {
            let mut order = V1Order::default();
            let mut partial = StateVector::default();
            partial.set_max(1, 1);
            let first = [1, 1, 1, 0, 4, 1, 1, b't', 3, b'a', b'b', b'c', 0];
            order.ingest_remote_v1(scan_update(&first)?, StateVector::default(), &partial);
            let suffix = &order.pending.clients[&1][0];
            assert_eq!((suffix.id.clock, suffix.end), (1, 3));
            assert!(order.pending.entries.dependencies(suffix).is_empty());

            let mut rest = vec![1, 2, 1, 2];
            rest.extend(links);
            rest.extend([3, b'c', b'd', b'e']);
            root_map(&mut rest, "blocks", "later");
            rest.push(0);
            order.ingest_remote_v1(scan_update(&rest)?, partial.clone(), &partial);

            let queue = &order.pending.clients[&1];
            assert_eq!(queue.len(), 3);
            assert_eq!((queue[1].id.clock, queue[1].end), (3, 5));
            assert_eq!(order.pending.entries.dependencies(&queue[1]), [expected]);
            assert_eq!(order.pending.entries.deps, [expected]);
            assert_eq!(order.pending.arena, "blockslater");
            assert_eq!(order.pending.entries.parents.len(), 1);

            let mut deps = vec![1, 1, 3, 0];
            root_map(&mut deps, "blocks", "earlier");
            deps.push(0);
            let mut full = partial.clone();
            full.set_max(1, 6);
            full.set_max(3, 1);
            order.ingest_remote_v1(scan_update(&deps)?, partial, &full);
            assert!(!order.has_pending());
            let mut keys = [
                ("later".into(), TypeIdentity::Item(Id::new(1, 5))),
                ("earlier".into(), TypeIdentity::Item(Id::new(3, 0))),
            ];
            order.rank_new(&MapParent::Root("blocks".into()), &mut keys, 9);
            assert_eq!(keys.map(|(key, _)| key), ["earlier", "later"]);
        }
        Ok(())
    }

    #[test]
    fn rank_single_item_keeps_its_sequence_for_later_batches() {
        let mut order = V1Order::default();
        let parent = MapParent::Root("blocks".into());
        let id = TypeIdentity::Item(Id::new(1, 3));
        order.rank_new(&parent, &mut [("first".into(), id.clone())], 1);

        let mut entries = [
            ("second".into(), TypeIdentity::Item(Id::new(1, 0))),
            ("first".into(), id),
        ];
        order.rank_new(&parent, &mut entries, 1);
        assert_eq!(entries.map(|(key, _)| key), ["first", "second"]);
    }

    #[test]
    fn rank_preserves_first_key_write_across_map_creations() -> JwstCodecResult<()> {
        let mut bytes = vec![1, 3, 1, 0];
        for key in ["畫框🙂", "另一框", "畫框🙂"] {
            root_map(&mut bytes, "畫布🗺", key);
        }
        bytes.push(0);
        let incoming = scan_update(&bytes)?;
        assert_eq!(incoming.headers.arena, "畫布🗺畫框🙂另一框畫框🙂");
        assert_eq!(incoming.map_count, 3);

        let mut order = V1Order::default();
        let mut post = StateVector::default();
        post.set_max(1, 3);
        order.ingest_remote_v1(incoming, StateVector::default(), &post);
        let mut entries = [
            ("另一框".into(), TypeIdentity::Item(Id::new(1, 1))),
            ("畫框🙂".into(), TypeIdentity::Item(Id::new(1, 2))),
        ];
        order.rank_new(&MapParent::Root("畫布🗺".into()), &mut entries, 2);
        assert_eq!(entries.map(|(key, _)| key), ["畫框🙂", "另一框"]);
        Ok(())
    }

    #[test]
    fn retry_keeps_owned_keys_across_batch_clear_and_queue_merge() -> JwstCodecResult<()> {
        let mut order = V1Order::default();
        let mut tail = vec![1, 2, 1, 1];
        root_map(&mut tail, "畫布", "乙🙂");
        root_map(&mut tail, "畫布", "甲");
        tail.push(0);

        let state = StateVector::default();
        order.ingest_remote_v1(scan_update(&tail)?, state.clone(), &state);
        assert!(order.has_pending());
        order.clear_batch();

        // The head unlocks the old tail and the duplicate waits for clock 1.
        let mut head = vec![2, 1, 1, 0];
        root_map(&mut head, "畫布", "丙");
        head.extend([1, 1, 2]);
        root_map(&mut head, "畫布", "甲");
        head.push(0);
        let mut post = StateVector::default();
        post.set_max(1, 3);
        order.ingest_remote_v1(scan_update(&head)?, state.clone(), &post);
        assert!(!order.has_pending());

        let mut entries = [
            ("甲".into(), TypeIdentity::Item(Id::new(9, 0))),
            ("乙🙂".into(), TypeIdentity::Item(Id::new(9, 1))),
            ("丙".into(), TypeIdentity::Item(Id::new(9, 2))),
        ];
        order.rank_new(&MapParent::Root("畫布".into()), &mut entries, 9);
        assert_eq!(entries.map(|(key, _)| key), ["丙", "乙🙂", "甲"]);
        Ok(())
    }

    #[test]
    fn pending_arena_survives_duplicate_batches_and_partial_retries() -> JwstCodecResult<()> {
        let mut order = V1Order::default();
        let mut state = StateVector::default();
        let mut tail = vec![2, 1, 1, 1];
        root_map(&mut tail, "畫布", "甲🙂");
        tail.extend([1, 2, 1]);
        root_map(&mut tail, "畫布", "乙🙂");
        tail.push(0);

        for _ in 0..3 {
            order.ingest_remote_v1(scan_update(&tail)?, state.clone(), &state);
            assert_eq!(order.pending.arena.len(), "畫布甲🙂畫布乙🙂".len());
            order.clear_batch();
        }

        let mut first = vec![2, 1, 1, 0];
        root_map(&mut first, "畫布", "先");
        first.extend([1, 3, 1]);
        root_map(&mut first, "畫布", "丙🙂");
        first.push(0);
        let mut post_first = StateVector::default();
        post_first.set_max(1, 2);
        order.ingest_remote_v1(scan_update(&first)?, state.clone(), &post_first);
        assert_eq!(order.pending.clients.len(), 2);
        assert!(!order.pending.arena.contains("甲🙂"));
        let id = TypeIdentity::Item(Id::new(9, 0));
        let parent = MapParent::Root("畫布".into());
        let mut keys = [("甲🙂".into(), id.clone()), ("先".into(), id.clone())];
        order.rank_new(&parent, &mut keys, 9);
        assert_eq!(keys.map(|(key, _)| key), ["先", "甲🙂"]);
        order.clear_batch();

        state.set_max(1, 2);
        let mut rest = vec![2, 1, 2, 0];
        root_map(&mut rest, "畫布", "後二");
        rest.extend([1, 3, 0]);
        root_map(&mut rest, "畫布", "後三");
        rest.push(0);
        let mut post_rest = state.clone();
        post_rest.set_max(2, 2);
        post_rest.set_max(3, 2);
        order.ingest_remote_v1(scan_update(&rest)?, state.clone(), &post_rest);
        let mut keys = [
            ("乙🙂".into(), id.clone()),
            ("後二".into(), id.clone()),
            ("丙🙂".into(), id.clone()),
            ("後三".into(), id),
        ];
        order.rank_new(&parent, &mut keys, 9);
        assert_eq!(keys.map(|(key, _)| key), ["後三", "後二", "丙🙂", "乙🙂"]);
        assert!(!order.has_pending());
        assert_eq!(order.pending.arena.capacity(), 0);
        Ok(())
    }

    #[test]
    fn wire_modes_agree_on_invalid_lengths_and_utf8() {
        let mut large_count = vec![1];
        large_count.extend([255; 9]);
        large_count.extend([1, 1, 0]);
        let mut good = vec![1, 2, 1, 0];
        root_map(&mut good, "畫布", "甲");
        good.extend([0x84, 1, 0, 4]);
        good.extend("🙂".as_bytes());
        good.push(0);
        assert!(matches!(scan_for_remote_apply(&good, false), Ok(Some(_))));
        assert!(scan_update(&good).is_ok());

        let mut invalid_text = good.clone();
        let text_start = good.len() - 5;
        invalid_text[text_start] = 0xff;
        let mut invalid_root = good.clone();
        invalid_root[7] = 0xff;
        let mut invalid_key = good.clone();
        invalid_key[14] = 0xff;
        for bytes in [large_count, invalid_text, invalid_root, invalid_key] {
            assert!(scan_for_remote_apply(&bytes, false).is_err());
            assert!(scan_update(&bytes).is_err());
        }
        for end in 0..good.len() {
            assert!(
                scan_for_remote_apply(&good[..end], false).is_err(),
                "prefix {end}"
            );
            assert!(scan_update(&good[..end]).is_err(), "prefix {end}");
        }
    }

    #[test]
    fn truncated_first_pass_blocks_beyond_post_state_and_preserves_order_on_resume()
    -> JwstCodecResult<()> {
        let mut update = vec![1, 3, 2, 0];
        root_map(&mut update, "canvas", "first");
        root_map(&mut update, "canvas", "second");
        root_map(&mut update, "canvas", "third");
        update.push(0);

        let mut order = V1Order::default();
        let pre_state = StateVector::default();
        let mut post_truncated = StateVector::default();
        post_truncated.set_max(2, 1);
        order.ingest_remote_v1(scan_update(&update)?, pre_state, &post_truncated);
        assert!(
            order.has_pending(),
            "entries at or past post_state must remain pending instead of being dropped"
        );
        order.clear_batch();

        // Resume with an empty follow-up once y-octo finishes integrating clocks 1..3.
        let mut post_full = StateVector::default();
        post_full.set_max(2, 3);
        order.ingest_remote_v1(scan_update(&[0, 0])?, post_truncated, &post_full);

        let parent = MapParent::Root("canvas".into());
        let mut keys = [
            ("third".into(), TypeIdentity::Item(Id::new(2, 2))),
            ("second".into(), TypeIdentity::Item(Id::new(2, 1))),
        ];
        order.rank_new(&parent, &mut keys, 9);
        assert_eq!(keys.map(|(k, _)| k), ["second", "third"]);
        assert!(!order.has_pending());
        Ok(())
    }
}
