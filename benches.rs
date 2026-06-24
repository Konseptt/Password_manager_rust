use criterion::{criterion_group, criterion_main, Criterion};

fn benchmark_update(c: &mut Criterion) {
    // This is hard to bench because it requires eframe context which is deeply nested in winit, etc.
}

criterion_group!(benches, benchmark_update);
criterion_main!(benches);
