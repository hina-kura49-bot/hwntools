//! AI-*: on-device machine-learning model files and whether they look encrypted.

use super::FileCtx;
use crate::finding::{Finding, Sink};
use crate::util::{entropy, extension};

/// Extensions of common edge-AI model formats.
const MODEL_EXTENSIONS: &[(&str, &str)] = &[
    ("tflite", "TensorFlow Lite"),
    ("onnx", "ONNX"),
    ("rknn", "Rockchip RKNN"),
    ("kmodel", "Kendryte kmodel"),
    ("engine", "TensorRT engine"),
    ("trt", "TensorRT engine"),
    ("pt", "PyTorch"),
    ("pth", "PyTorch"),
    ("ptl", "PyTorch Lite"),
    ("torchscript", "TorchScript"),
    ("mnn", "Alibaba MNN"),
    ("om", "Huawei Ascend OM"),
    ("bmodel", "Sophgo bmodel"),
    ("cvimodel", "CVITEK cvimodel"),
    ("hef", "Hailo HEF"),
    ("xmodel", "Xilinx Vitis AI xmodel"),
    ("dlc", "Qualcomm SNPE DLC"),
    ("gguf", "GGUF (llama.cpp)"),
    ("ggml", "GGML"),
    ("safetensors", "safetensors"),
    ("caffemodel", "Caffe"),
    ("tmfile", "Tengine"),
    ("nb", "VeriSilicon/Amlogic NBG"),
];

/// Recognise a plaintext model header.
fn known_header(data: &[u8]) -> Option<&'static str> {
    let at = |off: usize, magic: &[u8]| {
        data.len() >= off + magic.len() && &data[off..off + magic.len()] == magic
    };
    if at(4, b"TFL3") {
        Some("TFL3 flatbuffer")
    } else if at(0, b"RKNN") {
        Some("RKNN header")
    } else if at(0, b"GGUF") {
        Some("GGUF header")
    } else if at(0, b"KMDL") {
        Some("kmodel header")
    } else if at(0, b"PK\x03\x04") {
        Some("zip archive")
    } else if at(0, b"\x80\x02") || at(0, b"\x80\x04") {
        Some("python pickle")
    } else if at(0, b"\x89HDF") {
        Some("HDF5")
    } else if data.len() > 9 && data[8] == b'{' {
        Some("safetensors JSON header")
    } else if at(0, &[0x08]) && data.len() > 2 && data[1] < 0x20 {
        Some("protobuf (ONNX-like)")
    } else {
        None
    }
}

pub fn check(ctx: &FileCtx, out: &mut Sink) {
    let Some(ext) = extension(ctx.rel) else {
        return;
    };
    let Some((_, format)) = MODEL_EXTENSIONS.iter().find(|(e, _)| *e == ext) else {
        return;
    };
    // `.nb` and `.engine` are generic; require some size to avoid noise.
    if ctx.data.len() < 1024 {
        return;
    }
    let sample = &ctx.data[..ctx.data.len().min(1 << 20)];
    let h = entropy(sample);
    let size_kib = ctx.data.len() / 1024;
    match known_header(ctx.data) {
        Some(header) => out.push(
            Finding::new("AI-001", ctx.rel, format!("{format} model stored in plaintext ({header})"))
                .evidence(format!("{size_kib} KiB, entropy {h:.2} bits/byte")),
        ),
        None if h > 7.95 => out.push(
            Finding::new(
                "AI-002",
                ctx.rel,
                format!("{format} model has no known header and near-random content; likely encrypted"),
            )
            .evidence(format!("{size_kib} KiB, entropy {h:.2} bits/byte")),
        ),
        None => out.push(
            Finding::new(
                "AI-001",
                ctx.rel,
                format!("{format} model with unrecognised header but low entropy; probably not encrypted"),
            )
            .evidence(format!("{size_kib} KiB, entropy {h:.2} bits/byte")),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(rel: &str, data: &[u8]) -> Vec<Finding> {
        let ctx = FileCtx::new(rel, data);
        let mut out = Sink::new();
        check(&ctx, &mut out);
        out.into_findings()
    }

    /// Deterministic pseudo-random bytes (xorshift) to mimic ciphertext.
    fn noise(n: usize) -> Vec<u8> {
        let mut x: u64 = 0x9e3779b97f4a7c15;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    #[test]
    fn plaintext_tflite_detected() {
        let mut data = vec![0x1c, 0, 0, 0];
        data.extend_from_slice(b"TFL3");
        data.extend(std::iter::repeat_n(0x3fu8, 4096));
        let f = run("/usr/share/models/face.tflite", &data);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "AI-001");
        assert!(f[0].message.contains("TensorFlow Lite"));
    }

    #[test]
    fn encrypted_rknn_detected_by_entropy() {
        let f = run("/oem/model/yolo.rknn", &noise(64 * 1024));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "AI-002");
    }

    #[test]
    fn low_entropy_unknown_header_is_plaintext() {
        let data: Vec<u8> = (0..8192u32).map(|i| (i % 7) as u8 + 0x40).collect();
        let f = run("/opt/ai/net.kmodel", &data);
        assert_eq!(f[0].rule_id, "AI-001");
    }

    #[test]
    fn non_model_files_ignored() {
        assert!(run("/etc/config.json", &noise(4096)).is_empty());
        assert!(run("/tiny.onnx", b"\x08\x07").is_empty());
    }
}
