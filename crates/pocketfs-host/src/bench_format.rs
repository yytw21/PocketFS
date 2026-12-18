//! A/B benchmark for format-aware prefetch against a real phone.
//!
//! Each round builds a fresh cache (so nothing is shared between modes) over the same
//! connection pool, and alternates which mode goes first. A warm-up pass runs before the
//! rounds so the phone's own page cache is equally warm for both modes; what remains is
//! the effect of the PC-side prefetch on network round trips and transferred bytes.

use anyhow::{bail, Result};
use pocketfs_core::cache::CacheConfig;
use pocketfs_core::format_hint;
use pocketfs_core::{CachedRemoteFs, PocketFsClient};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct Options {
    pub dir: String,
    pub images: usize,
    pub head_kb: usize,
    pub video: Option<String>,
    pub rounds: usize,
}

#[derive(Default, Clone)]
struct Sample {
    total: Duration,
    per_file: Vec<Duration>,
    bytes: u64,
}

fn cfg(on: bool) -> CacheConfig {
    CacheConfig {
        format_prefetch: on,
        ..CacheConfig::default()
    }
}

fn pct(v: &[Duration], p: f64) -> Duration {
    if v.is_empty() {
        return Duration::ZERO;
    }
    let mut s = v.to_vec();
    s.sort();
    s[((s.len() - 1) as f64 * p).round() as usize]
}

fn median(v: &[Duration]) -> Duration {
    pct(v, 0.5)
}

fn ms(d: Duration) -> String {
    format!("{:.1} ms", d.as_secs_f64() * 1000.0)
}

fn mib(b: u64) -> String {
    format!("{:.2} MiB", b as f64 / (1024.0 * 1024.0))
}

/// Explorer-style thumbnail pass: open each image in name order and read its head.
fn thumbnail_pass(client: &Arc<PocketFsClient>, on: bool, dir: &str, files: &[String], head: usize) -> Result<Sample> {
    let fs = CachedRemoteFs::new(Arc::clone(client), cfg(on));
    fs.list(dir)?; // Explorer lists the folder before asking for thumbnails.
    let mut buf = vec![0u8; head];
    let mut s = Sample::default();
    let t = Instant::now();
    for f in files {
        let t1 = Instant::now();
        fs.read_at(&format!("{dir}/{f}"), 0, &mut buf)?;
        s.per_file.push(t1.elapsed());
    }
    s.total = t.elapsed();
    s.bytes = fs.stats().bytes_fetched_remote;
    Ok(s)
}

/// Player-style open: read the head, walk boxes to `moov`, read all of `moov` in 64 KiB
/// reads, then seek to the middle and read 1 MiB. Returns (time to index ready, seek time).
fn video_pass(client: &Arc<PocketFsClient>, on: bool, path: &str) -> Result<(Sample, Duration)> {
    let fs = CachedRemoteFs::new(Arc::clone(client), cfg(on));
    let len = fs.stat(path)?.size;
    let mut s = Sample::default();
    let t = Instant::now();
    let mut head = vec![0u8; 64 * 1024];
    fs.read_at(path, 0, &mut head)?;
    let span = format_hint::mp4_index_range(len, |off, n| {
        let mut b = vec![0u8; n];
        let got = fs.read_at(path, off, &mut b).ok()?;
        b.truncate(got);
        Some(b)
    });
    let Some(span) = span else { bail!("{path} has no moov box") };
    let mut buf = vec![0u8; 64 * 1024];
    let mut off = span.offset;
    while off < span.offset + span.size {
        let n = fs.read_at(path, off, &mut buf)?;
        if n == 0 {
            break;
        }
        off += n as u64;
    }
    s.total = t.elapsed();
    let t2 = Instant::now();
    let mut seek = vec![0u8; 1024 * 1024];
    fs.read_at(path, len / 2, &mut seek)?;
    let seek_t = t2.elapsed();
    s.bytes = fs.stats().bytes_fetched_remote;
    Ok((s, seek_t))
}

pub fn run(client: Arc<PocketFsClient>, o: Options) -> Result<()> {
    let probe = CachedRemoteFs::new(Arc::clone(&client), cfg(false));
    let entries = probe.list(&o.dir)?;
    let mut images: Vec<String> = entries
        .iter()
        .filter(|e| !e.is_dir && e.size > 0 && format_hint::is_thumbnail_source(&e.name))
        .map(|e| e.name.clone())
        .collect();
    images.sort_by_key(|n| n.to_lowercase());
    images.truncate(o.images);

    let video = o.video.clone().or_else(|| {
        entries
            .iter()
            .filter(|e| !e.is_dir && format_hint::is_isobmff_video(&e.name))
            .max_by_key(|e| e.size)
            .map(|e| format!("{}/{}", o.dir, e.name))
    });

    println!("# 格式感知预取 A/B 基准");
    println!();
    println!(
        "目录 `{}`，图片 {} 张（每张读前 {} KiB），视频 {}，轮数 {}（每轮两种模式交替先后，取中位数）",
        o.dir,
        images.len(),
        o.head_kb,
        video.as_deref().unwrap_or("无"),
        o.rounds
    );
    println!();

    if !images.is_empty() {
        let head = o.head_kb * 1024;
        thumbnail_pass(&client, false, &o.dir, &images, head)?; // warm-up
        let (mut off_s, mut on_s) = (Vec::new(), Vec::new());
        for r in 0..o.rounds {
            for on in if r % 2 == 0 { [false, true] } else { [true, false] } {
                let s = thumbnail_pass(&client, on, &o.dir, &images, head)?;
                if on { on_s.push(s) } else { off_s.push(s) }
            }
        }
        print_table("缩略图浏览（按名称顺序逐个读文件头）", &off_s, &on_s, true);
    }

    if let Some(v) = video {
        {
            let fs = CachedRemoteFs::new(Arc::clone(&client), cfg(false));
            let len = fs.stat(&v)?.size;
            let span = format_hint::mp4_index_range(len, |off, n| {
                let mut b = vec![0u8; n];
                let got = fs.read_at(&v, off, &mut b).ok()?;
                b.truncate(got);
                Some(b)
            });
            if let Some(sp) = span {
                println!(
                    "视频大小 {}，moov 位于 {:.1}% 处，大小 {}",
                    mib(len),
                    100.0 * sp.offset as f64 / len as f64,
                    mib(sp.size)
                );
                println!();
            }
        }
        video_pass(&client, false, &v)?; // warm-up
        let (mut off_s, mut on_s, mut off_seek, mut on_seek) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for r in 0..o.rounds {
            for on in if r % 2 == 0 { [false, true] } else { [true, false] } {
                let (s, seek) = video_pass(&client, on, &v)?;
                if on {
                    on_s.push(s);
                    on_seek.push(seek);
                } else {
                    off_s.push(s);
                    off_seek.push(seek);
                }
            }
        }
        print_table("视频打开（读文件头 → 定位并读完 moov 索引）", &off_s, &on_s, false);
        println!("拖动到中间读 1 MiB：关闭 {}，开启 {}", ms(median(&off_seek)), ms(median(&on_seek)));
        println!();
    }
    Ok(())
}

fn print_table(title: &str, off: &[Sample], on: &[Sample], per_file: bool) {
    let tot = |v: &[Sample]| median(&v.iter().map(|s| s.total).collect::<Vec<_>>());
    let bytes = |v: &[Sample]| {
        let mut b: Vec<u64> = v.iter().map(|s| s.bytes).collect();
        b.sort();
        b[b.len() / 2]
    };
    let all = |v: &[Sample]| v.iter().flat_map(|s| s.per_file.clone()).collect::<Vec<_>>();
    let (t_off, t_on) = (tot(off), tot(on));
    let gain = 100.0 * (1.0 - t_on.as_secs_f64() / t_off.as_secs_f64().max(1e-9));
    println!("## {title}");
    println!();
    println!("| 指标 | 关闭格式预取 | 开启格式预取 |");
    println!("|---|---|---|");
    println!("| 总耗时（中位数） | {} | {} |", ms(t_off), ms(t_on));
    if per_file {
        let (a, b) = (all(off), all(on));
        println!("| 单文件 p50 | {} | {} |", ms(pct(&a, 0.5)), ms(pct(&b, 0.5)));
        println!("| 单文件 p95 | {} | {} |", ms(pct(&a, 0.95)), ms(pct(&b, 0.95)));
    }
    println!("| 从手机拉取的数据量 | {} | {} |", mib(bytes(off)), mib(bytes(on)));
    println!();
    println!("总耗时变化：{gain:+.1}%（正数表示更快）");
    println!();
}
