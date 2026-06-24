mod password_manager;
mod gui;
fn main() {
    println!("Benchmarking initialization...");
    let mut pm = password_manager::PasswordManager::new("bench_test.enc");
    let start = std::time::Instant::now();
    let _ = pm.initialize("test");
    println!("Initialization took: {:?}", start.elapsed());
}
