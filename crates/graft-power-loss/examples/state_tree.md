# Measuring the state tree on SQLite commits

Run `cargo run --locked -p graft-power-loss --example state_tree` from the Graft checkout. The example uses bundled SQLite and a temporary database. It compares committed 4 KiB page images, including the database header. Each SQLite transaction becomes one tree update. A production push that groups several transactions can share more paths.

## Choice of fanout

Use 16 as the candidate fanout for small updates. In the run below it more than halved median node writes compared with 64 for all three update patterns. A cold read of one page in this database traverses four nodes at 16, three at 64 and two at 256. At 16 the initial index also used 13% more bytes than at 64.

The workload started with 16,384 rows containing an integer and 850 bytes of padding in a 4,107-page database. It then ran 100 transactions of each kind in order. Each transaction incremented a counter in one row, 16 consecutive keys or 16 scattered keys. Page locations, segment tables and references to older segments accumulate across the run. The three fanouts see identical input.

| Updates | Fanout | Median written | p95 written | Median nodes read | Median bytes read |
|---|---:|---:|---:|---:|---:|
| One row | 16 | 5,252 | 5,492 | 51 | 43,492 |
| One row | 64 | 11,310 | 12,230 | 67 | 204,772 |
| One row | 256 | 26,202 | 26,442 | 18 | 198,357 |
| Nearby | 16 | 5,492 | 6,403 | 51 | 45,692 |
| Nearby | 64 | 12,110 | 15,197 | 67 | 207,572 |
| Nearby | 256 | 26,442 | 26,522 | 18 | 200,437 |
| Scattered | 16 | 29,957 | 32,372 | 179 | 171,820 |
| Scattered | 64 | 64,615 | 71,735 | 67 | 235,412 |
| Scattered | 256 | 133,530 | 156,801 | 18 | 218,277 |

All byte counts cover encoded nodes only. The initial tree took 227,657, 201,661 and 195,717 bytes respectively. Reads count fetches of complete parent nodes from an in-memory store with no cache or coalescing. They exclude the verification walk after each workload. There are no S3 latency or billing measurements here.

A changed inner node needs the content hashes of all its present children. Each child stores its own content hash. Even when only one child changed, a cold writer opens its unchanged siblings to authenticate those hashes. Scattered updates at 16 therefore incurred 179 node reads at the median. A cache of verified nodes and grouping nearby reads matter for a remote writer.

## Scope of the checks

The library accepts a root and an ordered source of ranges. Its caller must authenticate the commit, bind the source to that snapshot and provide manifest sizes. The format remains experimental. The existing production log still writes its original commits.

The sibling `graft-dst` checkout has a `scripts/test-state-tree.sh` runner. Run it there with the Graft checkout as its argument. It snapshots uncommitted sources, builds isolated images, runs the deterministic disk workload, checks a fresh boot, runs the signed Jepsen-style histories and samples power cuts on the current push path. The Jepsen clients use the candidate tree as a per-worker shadow of reads from the production engine. The tests exercise the codec and update algorithm alongside live operations. Once the new signed format is wired through the runtime, the same histories and power cuts must run against that path directly.
