use std::{
    fmt::{Debug, Display},
    ops::{BitAndAssign, BitOrAssign, BitXorAssign, SubAssign},
};

use ::u24::U24;
use num::{
    cast::AsPrimitive,
    traits::{ConstOne, ConstZero},
};
use u24::u24;
use zerocopy::{BE, FromBytes, Immutable, IntoBytes, KnownLayout, U16, U32, Unaligned};

use crate::{
    codec::{Encodable, partition_ref::PartitionRef},
    never::Never,
    partition::Partition,
    segment::SplitSegment,
    traits::{
        Complement, Cut, DefaultFull, Optimizable, PartitionRead, PartitionWrite, TruncateFrom,
    },
};

#[doc(hidden)]
pub trait Level: Sized + Clone + Copy {
    const DEBUG_NAME: &'static str;

    type LevelDown: Level;

    type Down: PartitionRead<Self::LevelDown>
        + PartitionWrite<Self::LevelDown>
        + Optimizable
        + Encodable
        + Default
        + DefaultFull
        + Debug
        + Clone
        + Eq
        + PartialEq
        + Complement
        + Extend<<Self::LevelDown as Level>::Value>
        + Cut<Out = Self::Down>
        + From<Partition<Self::LevelDown>>
        + for<'a> Cut<PartitionRef<'a, Self::LevelDown>, Out = Self::Down>
        + for<'a> PartialEq<PartitionRef<'a, Self::LevelDown>>
        + for<'a> BitOrAssign<&'a Self::Down>
        + for<'a> BitOrAssign<&'a PartitionRef<'a, Self::LevelDown>>
        + for<'a> BitAndAssign<&'a Self::Down>
        + for<'a> BitAndAssign<&'a PartitionRef<'a, Self::LevelDown>>
        + for<'a> BitXorAssign<&'a Self::Down>
        + for<'a> BitXorAssign<&'a PartitionRef<'a, Self::LevelDown>>
        + for<'a> SubAssign<&'a Self::Down>
        + for<'a> SubAssign<&'a PartitionRef<'a, Self::LevelDown>>
        + for<'a> From<&'a PartitionRef<'a, Self::LevelDown>>;

    type Value: num::PrimInt
        + AsPrimitive<usize>
        + SplitSegment<Rest = <Self::LevelDown as Level>::Value>
        + TruncateFrom<usize>
        + ConstZero
        + ConstOne
        + Debug
        + Display
        + Clone
        + range_set_blaze::Integer;

    type ValueUnaligned: IntoBytes
        + FromBytes
        + Unaligned
        + Immutable
        + KnownLayout
        + Into<Self::Value>
        + From<Self::Value>
        + Ord
        + Debug
        + Display
        + Copy;

    const BITS: usize;
    /// Number of values this level can hold. On targets where `usize` is
    /// narrower than `BITS + 1` bits (wasm32: `High::BITS == 32`) the exact
    /// value, 2^32, does not fit, so it saturates at `usize::MAX` (2^32 - 1).
    ///
    /// LIMIT on such targets: a top-level set is correct only while it holds
    /// at most 2^32 - 2 values. With 2^32 - 1 values its cardinality equals
    /// this saturated constant, so optimizing it turns it into `Full`, a
    /// different set; a `Full` top-level partition iterates `0..u32::MAX`
    /// and so omits `u32::MAX`; and the cardinality of all 2^32 values
    /// overflows `usize`. Separately, optimizing a top-level set of about 2^30
    /// or more values overflows the size estimates (`cardinality * 4 + 5`), which
    /// panics where overflow is checked. Lower levels (16 and 8 bits) are
    /// exact. 64-bit targets are unaffected: there this constant is 2^32
    /// as upstream.
    const MAX_LEN: usize = if Self::BITS >= usize::BITS as usize {
        usize::MAX
    } else {
        1 << Self::BITS
    };
    const ALLOW_TREE: bool = Self::BITS > 8;
}

/// High is an internal type which is only exposed in docs due to it's usage in
/// the `PartitionRead` trait.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct High;

impl Level for High {
    const DEBUG_NAME: &'static str = "High";

    type LevelDown = Mid;
    type Down = Partition<Self::LevelDown>;
    type Value = u32;
    type ValueUnaligned = U32<BE>;

    const BITS: usize = 32;
}

#[doc(hidden)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Mid;

impl Level for Mid {
    const DEBUG_NAME: &'static str = "Mid";

    type LevelDown = Low;
    type Down = Partition<Self::LevelDown>;
    type Value = u24;
    type ValueUnaligned = U24<BE>;

    const BITS: usize = 24;
}

#[doc(hidden)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Low;

impl Level for Low {
    const DEBUG_NAME: &'static str = "Low";

    type LevelDown = Block;
    type Down = Partition<Self::LevelDown>;
    type Value = u16;
    type ValueUnaligned = U16<BE>;

    const BITS: usize = 16;
}

#[doc(hidden)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Block;

impl Level for Block {
    const DEBUG_NAME: &'static str = "Block";

    type LevelDown = Never;
    type Down = Never;
    type Value = u8;
    type ValueUnaligned = u8;

    const BITS: usize = 8;
}
