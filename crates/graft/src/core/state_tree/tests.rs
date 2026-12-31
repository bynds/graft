use super::*;

const WIDTHS: [Fanout; 3] = [Fanout::Sixteen, Fanout::SixtyFour, Fanout::TwoFiftySix];

fn locator() -> Locator {
    let mut log = [1; 16];
    log[0] = 0xa0;
    let mut id = [2; 16];
    id[0] = 0xc0;
    Locator {
        segment: Segment {
            log: LogId::try_from(log).unwrap(),
            slot: LSN::FIRST,
            id: SegmentId::try_from(id).unwrap(),
        },
        offset: 9,
        length: 123,
    }
}

fn entry() -> Entry {
    Entry::Page {
        hash: page_hash(PageIdx::FIRST, &Page::from(&[7; 4096])).unwrap(),
        frame_index: 0,
        locator: locator(),
    }
}

fn one(position: Position, entry: Entry, children: impl IntoIterator<Item = Hash>) -> Node {
    let mut entries = vec![None; position.fanout.width()];
    entries[0] = Some(entry);
    Node::build(position, entries, children).unwrap()
}

#[test]
fn vectors() {
    let f = Fanout::Sixteen;
    assert_eq!(
        f.empty_root(PageCount::ZERO).to_hex().as_str(),
        "fa7c46400235e592a623d3bfdb6b3d6c9965c56b1192050e2df37f1e9347fc45"
    );
    assert_eq!(
        f.empty_root(PageCount::ONE).to_hex().as_str(),
        "650ef5f0629d420afbb5f9162d134d7e642ea80a5bcb721c4d064e87f9d71a68"
    );
    assert_eq!(page_hash(PageIdx::FIRST, &Page::EMPTY), None);
    let page = Page::from(&[7; 4096]);
    let digest = page_hash(PageIdx::FIRST, &page).unwrap();
    assert_eq!(
        digest.to_hex().as_str(),
        "60bb4ff14801281e0ff379395832de03e4e92ae3acee50a9ec8af8668ca889cc"
    );
    assert_ne!(page_hash(PageIdx::LAST, &page), Some(digest));

    let leaf = one(f.root(PageCount::ONE).unwrap(), entry(), []);
    assert_eq!(
        leaf.content.to_hex().as_str(),
        "93cbf9ddeb26f9455272c6b8cbc9540e49119f56cdcd57ecdaa93672122fc617"
    );
    let (bytes, placement) = leaf.encode();
    assert_eq!(
        placement.to_hex().as_str(),
        "34fca071a577742ef061869f77198e1b77c19883a49c031c6f4780bb9d020416"
    );
    let root = f.root(PageCount::new(17)).unwrap();
    let old = Node::decode(&bytes, root.child(0).unwrap(), placement).unwrap();
    let parent = one(
        root,
        Entry::Child { placement, locator: locator() },
        [old.content],
    );
    assert_eq!(
        parent.content.to_hex().as_str(),
        "aa26a278bbf3e8254353687e94f379d2a4af737781eb77e7aba057bb7ff3857d"
    );
    assert_eq!(parent.verify_content([]), Err(NodeError::Content));
    assert_eq!(parent.verify_content([digest]), Err(NodeError::Content));
    assert_eq!(
        parent.verify_content([leaf.content; 2]),
        Err(NodeError::Content)
    );
    assert_eq!(parent.verify_content([leaf.content]), Ok(parent.content));
}

#[test]
fn geometry() {
    for f in WIDTHS {
        assert_eq!(f.root(PageCount::ZERO), None);
        let mut boundary = f.width() as u64;
        let mut height = 1;
        while boundary <= u64::from(u32::MAX) {
            let count = PageCount::new(boundary as u32);
            assert_eq!(f.height(count), height);
            let grown = f.root(count.saturating_incr()).unwrap();
            assert_eq!(grown.height(), height + 1);
            assert_eq!(grown.child(0).unwrap().first(), 0);
            assert_eq!(grown.child(1).unwrap().first(), count.to_u32());
            assert_eq!(grown.child(2), None);
            height += 1;
            boundary *= f.width() as u64;
        }
        let mut p = f.root(PageCount::MAX).unwrap();
        assert_eq!(p.height(), height);
        while p.height() > 1 {
            let slot = p.slot(PageIdx::LAST).unwrap();
            assert_eq!(p.child(slot + 1), None);
            p = p.child(slot).unwrap();
        }
        assert_eq!(p.page(f.width() - 2), Some(PageIdx::LAST));
        assert_eq!(p.page(f.width() - 1), None);
        assert_eq!(p.slot(PageIdx::FIRST), None);
    }
}

#[test]
fn segment_table_roundtrip() {
    for f in WIDTHS {
        let p = f.root(PageCount::new(f.width() as u32)).unwrap();
        for distinct in [false, true] {
            let entries = (0..f.width())
                .map(|i| {
                    let mut loc = locator();
                    if distinct {
                        loc.segment.slot = LSN::try_from(i as u64 + 1).unwrap();
                    }
                    Some(Entry::Page {
                        hash: Hash::from_bytes([i as u8; 32]),
                        frame_index: (i % 64) as u8,
                        locator: loc,
                    })
                })
                .collect();
            let node = Node::build(p, entries, []).unwrap();
            let (bytes, h) = node.encode();
            assert_eq!(
                bytes.len(),
                39 + f.width() * 47 + if distinct { 40 * f.width() } else { 40 }
            );
            assert_eq!(Node::decode(&bytes, p, h), Ok(node));
        }
    }
}

#[test]
fn canonical_form() {
    let root = Fanout::Sixteen.root(PageCount::new(17)).unwrap();
    let p = root.child(0).unwrap();
    let node = one(p, entry(), []);
    let (bytes, h) = node.encode();
    let decode = |bytes: &[u8]| Node::decode(bytes, p, blake3::derive_key(PLACEMENT, bytes).into());
    assert_eq!(Node::decode(&bytes, root, h), Err(NodeError::Position));
    assert_eq!(
        Node::decode(&bytes, root.child(1).unwrap(), h),
        Err(NodeError::Position)
    );
    assert_eq!(
        Node::decode(&bytes, p, node.content),
        Err(NodeError::Placement)
    );
    for len in 0..bytes.len() {
        assert!(decode(&bytes[..len]).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(decode(&trailing), Err(NodeError::Encoding));
    for (i, value) in [(0, 2), (39, 2), (72, 1)] {
        let mut bad = bytes.clone();
        bad[i] = value;
        assert_eq!(decode(&bad), Err(NodeError::Encoding));
    }
    let mut bad = bytes;
    bad[7] ^= 1;
    assert_eq!(decode(&bad), Err(NodeError::Content));
    let mut empty = bad[..39].to_vec();
    empty.extend([0; 16]);
    assert_eq!(decode(&empty), Err(NodeError::Empty));

    let mut entries = vec![None; 16];
    entries[1] = Some(entry());
    assert_eq!(
        Node::build(root.child(1).unwrap(), entries.clone(), []),
        Err(NodeError::Position)
    );
    assert_eq!(
        Node::build(root, entries.clone(), []),
        Err(NodeError::Position)
    );
    for (offset, length, index) in [(0, 0, 0), (u64::MAX, 1, 0), (1, 524289, 0), (1, 1, 64)] {
        entries[1] = Some(Entry::Page {
            hash: h,
            frame_index: index,
            locator: Locator { offset, length, ..locator() },
        });
        assert_eq!(Node::build(p, entries.clone(), []), Err(NodeError::Locator));
    }
}

use crate::testutil::state_tree::Segments;

#[test]
fn every_height_and_back() {
    for f in WIDTHS {
        let mut store = Segments::default();
        let mut change = Changes::new(PageCount::ZERO);
        change.write(PageIdx::FIRST, Page::from(&[7; 4096]));
        let first = store
            .apply(&Root::empty(f, PageCount::ZERO), &change)
            .unwrap()
            .root;
        let mut root = first.clone();
        for count in [PageCount::new(2), PageCount::MAX, PageCount::ONE] {
            let mut changes = Changes::new(root.count);
            changes.resize(count);
            let update = store.apply(&root, &changes).unwrap();
            root = update.root;
            root.verify(&store).unwrap();
            assert_eq!(
                root.read(&store, PageIdx::FIRST).unwrap(),
                Page::from(&[7; 4096])
            );
            if count == PageCount::new(2) {
                assert_eq!(root.content, first.content);
                assert!(!root.same_state(&store, &first, &store).unwrap());
                assert_ne!(root, first);
                assert!(update.bytes.is_empty());
            }
        }
        assert_eq!(root, first);
        let mut changes = Changes::new(first.count);
        changes.write(PageIdx::LAST, Page::from(&[42; 4096]));
        let max = store.apply(&root, &changes).unwrap().root;
        assert_eq!(
            max.read(&store, PageIdx::LAST).unwrap(),
            Page::from(&[42; 4096])
        );
        let mut clear = Changes::new(max.count);
        clear.resize(PageCount::ZERO);
        clear.resize(max.count);
        let empty = store.apply(&max, &clear).unwrap();
        assert!(empty.bytes.is_empty());
        assert_eq!(empty.root, Root::empty(f, PageCount::MAX));
    }
}

#[test]
fn ordered_changes_and_repack() {
    for f in WIDTHS {
        let empty = Root::empty(f, PageCount::ZERO);
        let mut store = Segments::default();
        let mut data = Changes::new(empty.count);
        let count = PageCount::new(270);
        for page in count.iter() {
            data.write(page, Page::from(&[(page.to_u32() % 255 + 1) as u8; 4096]));
        }
        let before = store.apply(&empty, &data).unwrap().root;
        let mut later = Changes::new(count);
        later.resize(PageCount::new(65));
        later.resize(count);
        assert!(!later.is_unchanged());
        let cleared = store.apply(&before, &later).unwrap().root;
        let saved = later.clone();
        later.write(PageIdx::must_new(66), Page::from(&[97; 4096]));
        later.resize(PageCount::ONE);
        assert_eq!(later.resolve(PageIdx::must_new(65)), Some(Page::EMPTY));
        later = saved;
        later.write(PageIdx::must_new(258), Page::from(&[8; 4096]));
        later.write(PageIdx::must_new(2), Page::EMPTY);
        let after = store.apply(&before, &later).unwrap().root;
        data.append(later).unwrap();
        let repacked = store.apply(&empty, &data).unwrap().root;
        assert_eq!(after.content, repacked.content);
        assert_ne!(after.reference, repacked.reference);
        assert!(after.same_state(&store, &repacked, &store).unwrap());
        assert!(!after.same_state(&store, &before, &store).unwrap());
        for root in [&before, &cleared, &after, &repacked] {
            root.verify(&store).unwrap();
        }
        for page in count.iter() {
            let old = before.read(&store, page).unwrap();
            let expected = if page.to_u32() <= 65 {
                old
            } else {
                Page::EMPTY
            };
            assert_eq!(cleared.read(&store, page).unwrap(), expected);
            let value = data.resolve(page).unwrap();
            assert_eq!(after.read(&store, page).unwrap(), value);
            assert_eq!(repacked.read(&store, page).unwrap(), value);
        }
    }
}

#[test]
fn location_and_frame_checks_are_per_entry() {
    let mut store = Segments::default();
    let mut changes = Changes::new(PageCount::ZERO);
    let second = PageIdx::must_new(2);
    let good = Page::from(&[1; 4096]);
    changes.write(PageIdx::FIRST, good.clone());
    changes.write(second, Page::from(&[2; 4096]));
    let empty = Root::empty(Fanout::Sixteen, PageCount::ZERO);
    let mut root = store.apply(&empty, &changes).unwrap().root;
    let reference = root.reference.as_mut().unwrap();
    let position = empty.fanout.root(root.count).unwrap();
    let mut entries = reference.open(&store, position).unwrap().entries;
    if let Some(Entry::Page { frame_index, .. }) = &mut entries[1] {
        *frame_index = 0;
    }
    let leaf = Node::build(position, entries, []).unwrap();
    let (bytes, placement) = leaf.encode();
    reference.placement = placement;
    let segment = reference.locator.segment.clone();
    let mut contents = store.data[&segment].to_vec();
    contents[reference.locator.offset as usize..].copy_from_slice(&bytes);
    store.data.insert(segment.clone(), contents.into());
    assert_eq!(root.read(&store, PageIdx::FIRST).unwrap(), good);
    assert!(matches!(root.read(&store, second), Err(TreeError::Page)));
    assert!(matches!(root.verify_pages(&store), Err(TreeError::Page)));
    store.logs[0] = LogId::random();
    assert!(matches!(root.verify(&store), Err(TreeError::Reference)));
    store.logs.push(segment.log.clone());
    root.verify(&store).unwrap();
    store.logs.remove(0);
    store.data.remove(&segment);
    assert!(matches!(root.verify(&store), Err(TreeError::Reference)));
}

#[test]
fn incremental_matches_flat_page_model() {
    let mut seed = 1_u32;
    let mut random = || {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        seed
    };
    for f in WIDTHS {
        let mut store = Segments::default();
        let empty = Root::empty(f, PageCount::ZERO);
        let mut root = empty.clone();
        let mut model = Vec::new();
        for _ in 0..60 {
            let mut changes = Changes::new(root.count);
            for _ in 0..5 {
                let i = (random() % 600) as usize;
                if random() % 3 == 0 {
                    changes.resize(PageCount::new(i as u32));
                    model.resize(i, Page::EMPTY);
                } else {
                    model.resize(model.len().max(i + 1), Page::EMPTY);
                    model[i] = Page::from(&[(random() % 8) as u8; 4096]);
                    changes.write(PageIdx::must_new(i as u32 + 1), model[i].clone());
                }
            }
            root = store.apply(&root, &changes).unwrap().root;
            root.verify(&store).unwrap();
            assert_eq!(root.count.to_usize(), model.len());
            let mut fresh = Changes::new(PageCount::ZERO);
            fresh.resize(root.count);
            for (i, page) in model.iter().enumerate().rev() {
                if !page.is_empty() {
                    let idx = PageIdx::must_new(i as u32 + 1);
                    fresh.write(idx, page.clone());
                    assert_eq!(root.read(&store, idx).unwrap(), *page);
                }
            }
            assert_eq!(
                root.content,
                store.apply(&empty, &fresh).unwrap().root.content
            );
        }
    }
}

#[test]
fn full_leaf_vectors_at_each_height() {
    let vectors = [
        "07b3a27bd869499ebe716930bdfaabdb37ac4ade132863e4fb00b12b57f5d07e",
        "5ab12e1dc20ec81b325d2d82d0ae2599fc6f947c0a4417fbbca8786560ec0147",
        "032bd35b7548e51650c1597e2e354c37a056bd81431da1e6e9e1145310f5e10b",
        "dcad21e940780b7c4ea257858721359f171e3463af2c72ef2782e4325b5d0bd5",
        "fce467cfc67caa2e2ce94ffb5f91dc316702a4cb032f43e70846e41069cebc64",
        "5e25a34165a4b3e58b57eec373d36275aee686bc944b9cd0afa713da4992bb4d",
        "a8ed28aea00e9eb94fe3196c5580bf4802005d2708ab07ffd1ec494457cbe98b",
        "419bee23fab6b15dcb2a8a1fa136381c9cf276bbbde68760b03244b0dae3a746",
    ];
    let mut store = Segments::default();
    let mut root = Root::empty(Fanout::Sixteen, PageCount::ZERO);
    for i in (0..8).chain((0..7).rev()) {
        let mut changes = Changes::new(root.count);
        if root.count.is_empty() {
            for index in PageCount::new(16).iter() {
                changes.write(index, Page::from(&[7; 4096]));
            }
        }
        let count = if i == 0 { 16 } else { 16u32.pow(i as u32) + 1 };
        changes.resize(PageCount::new(count));
        root = store.apply(&root, &changes).unwrap().root;
        assert_eq!(root.content.to_hex().as_str(), vectors[i]);
        root.verify(&store).unwrap();
    }
}

#[test]
fn a_repack_claim_is_insufficient() {
    let mut store = Segments::default();
    let empty = Root::empty(Fanout::Sixteen, PageCount::ZERO);
    let mut change = Changes::new(empty.count);
    change.write(PageIdx::must_new(20), Page::from(&[7; 4096]));
    let original = store.apply(&empty, &change).unwrap().root;
    change.write(PageIdx::must_new(20), Page::from(&[8; 4096]));
    let mut changed = store.apply(&empty, &change).unwrap().root;

    // The whole path is placement-consistent, but the writer claimed the
    // old content at the new root. Only a walk uncovers the discrepancy.
    let reference = changed.reference.as_mut().unwrap();
    let mut segment = store.data[&reference.locator.segment].to_vec();
    let bytes = &mut segment[reference.locator.offset as usize..];
    bytes[7..39].copy_from_slice(original.content.as_bytes());
    reference.placement = blake3::derive_key(PLACEMENT, bytes).into();
    changed.content = original.content;
    store
        .data
        .insert(reference.locator.segment.clone(), segment.into());
    assert_eq!(
        changed.read(&store, PageIdx::must_new(20)).unwrap(),
        Page::from(&[8; 4096])
    );
    assert!(!original.same_state(&store, &changed, &store).unwrap());
    assert!(matches!(
        changed.verify(&store),
        Err(TreeError::Node(NodeError::Content))
    ));
}

#[test]
fn dependency_order_is_checked_on_every_open() {
    let mut store = Segments::default();
    let mut changes = Changes::new(PageCount::ZERO);
    changes.write(PageIdx::FIRST, Page::from(&[7; 4096]));
    let empty = Root::empty(Fanout::Sixteen, PageCount::ZERO);
    let base = store.apply(&empty, &changes).unwrap().root;
    store.logs.insert(0, LogId::random());
    let mut fork = Changes::new(base.count);
    fork.write(PageIdx::must_new(17), Page::from(&[9; 4096]));
    let root = store.apply(&base, &fork).unwrap().root;
    root.verify_pages(&store).unwrap();
    store.logs.swap(0, 1);
    assert!(matches!(
        root.read(&store, PageIdx::FIRST),
        Err(TreeError::Reference)
    ));
    store.logs.swap(0, 1);
    let mut short = root;
    short.reference.as_mut().unwrap().locator.offset += 1;
    assert!(matches!(short.verify(&store), Err(TreeError::Reference)));
}

#[test]
fn empty_is_never_a_stored_page_or_a_read_failure() {
    let index = PageIdx::FIRST;
    let mut store = Segments::default();
    let empty = Root::empty(FORMAT_FANOUT, PageCount::ONE);
    let mut changes = Changes::new(empty.count);
    changes.write(index, Page::from(&[3; 4096]));
    let present = store.apply(&empty, &changes).unwrap().root;
    changes.write(index, Page::EMPTY);
    let cleared = store.apply(&present, &changes).unwrap();
    assert!(cleared.bytes.is_empty());
    assert_eq!(cleared.root, empty);
    assert_eq!(cleared.root.read(&store, index).unwrap(), Page::EMPTY);

    let segment = present.reference.as_ref().unwrap().locator.segment.clone();
    store.data.remove(&segment);
    store.logs.insert(0, LogId::random());
    assert!(matches!(
        present.read(&store, index),
        Err(TreeError::Read(_))
    ));

    // Even with a digest calculated for a zero-filled page, a stored
    // entry is not a canonical encoding for an empty position.
    let bytes = zstd::bulk::compress(&[0; 4096], 3).unwrap();
    let mut raw = Hasher::new_derive_key(PAGE);
    raw.update(&1u32.to_be_bytes());
    raw.update(&[0; 4096]);
    assert!(matches!(
        super::reader::read_frame(&bytes, 0, index, raw.finalize()),
        Err(TreeError::Page)
    ));
}
