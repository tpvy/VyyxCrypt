pub const CALIBRATION_LUT_HEURISTIC: [f32; 11] = [
    0.0250,
    0.0511,
    0.0522,
    0.1482,
    0.3471,
    0.5000,
    0.6500,
    0.7800,
    0.8700,
    0.9400,
    0.9520,
];

pub const CALIBRATION_LUT_PACK: [f32; 11] = [
    0.0250,
    0.0511,
    0.0522,
    0.1482,
    0.3471,
    0.5000,
    0.6500,
    0.7800,
    0.8700,
    0.9400,
    0.9520,
];

pub fn calibrate_score(raw: f32, scorer_id: &str) -> f32 {
    if !raw.is_finite() || raw <= 0.0 {
        return 0.0;
    }
    let lut = if scorer_id == "heuristic_v1" {
        &CALIBRATION_LUT_HEURISTIC
    } else {
        &CALIBRATION_LUT_PACK
    };
    interpolate_lut_11(raw.clamp(0.0, 1.0), lut)
}

#[inline]
pub fn interpolate_lut_11(x: f32, lut: &[f32; 11]) -> f32 {
    let clamped = x.clamp(0.0, 1.0);
    let scaled = clamped * 10.0;
    let idx = (scaled.floor() as usize).min(9);
    let frac = scaled - (idx as f32);
    let y0 = lut[idx];
    let y1 = lut[idx + 1];
    (y0 + frac * (y1 - y0)).clamp(0.0, 1.0)
}

pub fn compute_ece_10bin(samples: &[(f32, bool)]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut bin_counts = [0usize; 10];
    let mut bin_correct = [0usize; 10];
    let mut bin_conf_sum = [0.0f64; 10];

    for &(conf, correct) in samples {
        let c = conf.clamp(0.0, 1.0) as f64;
        let bin = ((c * 10.0).floor() as usize).min(9);
        bin_counts[bin] += 1;
        if correct {
            bin_correct[bin] += 1;
        }
        bin_conf_sum[bin] += c;
    }

    let n = samples.len() as f64;
    let mut ece = 0.0f64;
    for b in 0..10 {
        let count = bin_counts[b];
        if count > 0 {
            let acc = (bin_correct[b] as f64) / (count as f64);
            let avg_conf = bin_conf_sum[b] / (count as f64);
            ece += ((count as f64) / n) * (acc - avg_conf).abs();
        }
    }
    ece
}

pub fn fit_isotonic_lut_11(samples: &[(f32, bool)]) -> [f32; 11] {
    let mut bin_counts = [0usize; 10];
    let mut bin_correct = [0usize; 10];

    for &(raw, correct) in samples {
        let c = raw.clamp(0.0, 1.0);
        let bin = ((c * 10.0).floor() as usize).min(9);
        bin_counts[bin] += 1;
        if correct {
            bin_correct[bin] += 1;
        }
    }

    let mut bin_acc = [0.0f64; 10];
    let mut weights = [0.0f64; 10];
    for b in 0..10 {
        let center = (b as f64 + 0.5) / 10.0;
        let c = bin_counts[b] as f64;
        let k = bin_correct[b] as f64;
        bin_acc[b] = (k + 1.0 * center) / (c + 1.0);
        weights[b] = c + 1.0;
    }

    let mut blocks: Vec<(f64, f64, usize)> = Vec::with_capacity(10);
    for b in 0..10 {
        blocks.push((bin_acc[b] * weights[b], weights[b], 1));
        while blocks.len() >= 2 {
            let n = blocks.len();
            let (s1, w1, l1) = blocks[n - 2];
            let (s2, w2, l2) = blocks[n - 1];
            if s1 / w1 > s2 / w2 {
                blocks.pop();
                blocks[n - 2] = (s1 + s2, w1 + w2, l1 + l2);
            } else {
                break;
            }
        }
    }

    let mut iso_bins = [0.0f32; 10];
    let mut cursor = 0usize;
    for (s, w, len) in blocks {
        let val = (s / w).clamp(0.01, 0.99) as f32;
        for i in 0..len {
            iso_bins[cursor + i] = val;
        }
        cursor += len;
    }

    let mut lut = [0.0f32; 11];
    lut[0] = (iso_bins[0] * 0.5).clamp(0.01, iso_bins[0]);
    for i in 1..10 {
        lut[i] = 0.5 * (iso_bins[i - 1] + iso_bins[i]);
    }
    lut[10] = iso_bins[9];
    lut
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_calibration_lut_monotonicity() {
        for w in CALIBRATION_LUT_HEURISTIC.windows(2) {
            assert!(w[0] <= w[1], "Heuristic LUT must be monotonic: {:?}", w);
        }
        for w in CALIBRATION_LUT_PACK.windows(2) {
            assert!(w[0] <= w[1], "Pack LUT must be monotonic: {:?}", w);
        }
        assert_eq!(calibrate_score(0.0, "heuristic_v1"), 0.0);
        let mid = calibrate_score(0.5, "heuristic_v1");
        let high = calibrate_score(0.95, "heuristic_v1");
        assert!(mid > 0.3 && mid < high);
        assert!(high <= 1.0);
    }

    #[test]
    fn test_compute_ece_10bin_perfect_and_imperfect() {
        let perfect = vec![(0.9, true); 9]
            .into_iter()
            .chain(std::iter::once((0.9, false)))
            .collect::<Vec<_>>();
        let ece = compute_ece_10bin(&perfect);
        assert!(ece.abs() < 1e-6, "expected 0.0 ECE, got {ece}");

        let overconfident = vec![(0.95, false); 10];
        let ece_bad = compute_ece_10bin(&overconfident);
        assert!((ece_bad - 0.95).abs() < 1e-6);
    }
}
