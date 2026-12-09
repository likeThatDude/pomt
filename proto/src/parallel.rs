#[cfg(not(target_arch = "wasm32"))]
pub use rayon::prelude::*;

#[cfg(target_arch = "wasm32")]
pub trait IntoParallelRange: Iterator + Sized {
    fn into_par_iter(self) -> Self {
        self
    }
}

#[cfg(target_arch = "wasm32")]
impl IntoParallelRange for std::ops::Range<u64> {}

#[cfg(target_arch = "wasm32")]
pub trait ParallelSlice<T> {
    fn par_iter(&self) -> std::slice::Iter<'_, T>;
    fn par_chunks(&self, size: usize) -> std::slice::Chunks<'_, T>;
}

#[cfg(target_arch = "wasm32")]
impl<T> ParallelSlice<T> for [T] {
    fn par_iter(&self) -> std::slice::Iter<'_, T> {
        self.iter()
    }

    fn par_chunks(&self, size: usize) -> std::slice::Chunks<'_, T> {
        self.chunks(size)
    }
}

#[cfg(target_arch = "wasm32")]
pub trait ParallelSortSlice<T: Ord> {
    fn par_sort_unstable(&mut self);
}

#[cfg(target_arch = "wasm32")]
impl<T: Ord> ParallelSortSlice<T> for [T] {
    fn par_sort_unstable(&mut self) {
        self.sort_unstable();
    }
}

#[cfg(target_arch = "wasm32")]
pub trait FlatMapIterExt: Iterator + Sized {
    fn flat_map_iter<U: IntoIterator, F: FnMut(Self::Item) -> U>(self, f: F) -> std::iter::FlatMap<Self, U, F> {
        self.flat_map(f)
    }
}

#[cfg(target_arch = "wasm32")]
impl<I: Iterator> FlatMapIterExt for I {}
