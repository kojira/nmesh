import AVFoundation
import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

/// 文字列の QR コード（CoreImage）。
struct QRCodeView: View {
    let text: String

    var body: some View {
        if let img = Self.image(text) {
            Image(uiImage: img)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .padding(10)
                .background(Color.white)
                .cornerRadius(8)
                .accessibilityLabel(Text("QR code"))
        }
    }

    static func image(_ text: String) -> UIImage? {
        let f = CIFilter.qrCodeGenerator()
        f.message = Data(text.utf8)
        f.correctionLevel = "M"
        guard let out = f.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)),
              let cg = CIContext().createCGImage(out, from: out.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}

/// 長い文字列（npub など）と、コピーのボタン。
struct CopyRow: View {
    let title: LocalizedStringKey
    let value: String
    var display: String?
    @State private var copied = false

    var body: some View {
        Button {
            UIPasteboard.general.string = value
            copied = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copied = false }
        } label: {
            HStack {
                Text(title).foregroundColor(.secondary)
                Spacer()
                Text(display ?? value)
                    .font(.system(.footnote, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .foregroundColor(.primary)
                Image(systemName: copied ? "checkmark" : "doc.on.doc")
                    .foregroundColor(.accentColor)
                    .accessibilityLabel(copied ? Text("Copied") : Text("Copy"))
            }
        }
    }
}

/// 共有のシート（UIActivityViewController）。
struct ShareSheet: UIViewControllerRepresentable {
    let items: [Any]
    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }
    func updateUIViewController(_ vc: UIActivityViewController, context: Context) {}
}

/// 共有するファイルや文字列（sheet(item:) 用）。
struct ShareItem: Identifiable {
    let id = UUID()
    let items: [Any]
}

/// QR を読む画面（AVFoundation）。カメラがない（シミュレータ）・許可がないときは、その旨を出す。
struct QRScannerSheet: View {
    let onCode: (String) -> Void
    @Environment(\.presentationMode) private var presentationMode
    @State private var problem: LocalizedStringKey?

    var body: some View {
        NavigationView {
            ZStack {
                if let problem {
                    VStack(spacing: 12) {
                        Image(systemName: "camera.fill").font(.largeTitle).foregroundColor(.secondary)
                        Text(problem).multilineTextAlignment(.center)
                        Text("Use Paste instead.").foregroundColor(.secondary)
                    }
                    .padding()
                } else {
                    QRScannerView(onCode: { code in
                        onCode(code)
                        presentationMode.wrappedValue.dismiss()
                    }, onProblem: { problem = $0 })
                    .ignoresSafeArea()
                }
            }
            .navigationTitle(Text("Scan QR code"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { presentationMode.wrappedValue.dismiss() }
                }
            }
        }
        .onAppear(perform: check)
    }

    private func check() {
        if AVCaptureDevice.default(for: .video) == nil {
            problem = "This device has no camera."
            return
        }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .denied, .restricted:
            problem = "Camera access is off. Turn it on in Settings › nmesh."
        default:
            break
        }
    }
}

private struct QRScannerView: UIViewControllerRepresentable {
    let onCode: (String) -> Void
    let onProblem: (LocalizedStringKey) -> Void

    func makeUIViewController(context: Context) -> ScannerViewController {
        let vc = ScannerViewController()
        vc.onCode = onCode
        vc.onProblem = onProblem
        return vc
    }

    func updateUIViewController(_ vc: ScannerViewController, context: Context) {}
}

final class ScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onCode: ((String) -> Void)?
    var onProblem: ((LocalizedStringKey) -> Void)?
    private let session = AVCaptureSession()
    private var preview: AVCaptureVideoPreviewLayer?
    private var done = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        AVCaptureDevice.requestAccess(for: .video) { ok in
            DispatchQueue.main.async {
                ok ? self.setup() : self.onProblem?("Camera access is off. Turn it on in Settings › nmesh.")
            }
        }
    }

    private func setup() {
        guard let dev = AVCaptureDevice.default(for: .video), let input = try? AVCaptureDeviceInput(device: dev),
              session.canAddInput(input) else {
            onProblem?("This device has no camera.")
            return
        }
        session.addInput(input)
        let out = AVCaptureMetadataOutput()
        guard session.canAddOutput(out) else { return }
        session.addOutput(out)
        out.setMetadataObjectsDelegate(self, queue: .main)
        out.metadataObjectTypes = [.qr]
        let p = AVCaptureVideoPreviewLayer(session: session)
        p.videoGravity = .resizeAspectFill
        p.frame = view.layer.bounds
        view.layer.addSublayer(p)
        preview = p
        let s = session
        DispatchQueue.global(qos: .userInitiated).async { s.startRunning() }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.layer.bounds
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        if session.isRunning { session.stopRunning() }
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
        guard !done, let obj = objects.first as? AVMetadataMachineReadableCodeObject, let s = obj.stringValue else { return }
        done = true
        session.stopRunning()
        onCode?(s)
    }
}

/// 状態の色の点。
struct StateDot: View {
    let state: DeviceRow.State
    var body: some View {
        Circle().fill(color).frame(width: 10, height: 10).accessibilityHidden(true)
    }
    var color: Color {
        switch state {
        case .direct, .relayed: return .green
        case .noDirect: return .orange
        case .trying: return .yellow
        case .offline: return .gray
        }
    }
}

extension DeviceRow.State {
    var label: LocalizedStringKey {
        switch self {
        case .direct: return "Direct"
        case .relayed(let via): return "Relayed (\(via))"
        case .noDirect: return "Can't connect directly"
        case .trying: return "Connecting…"
        case .offline: return "Offline"
        }
    }
}

/// エラーの表示（タイトルは訳す。core からの詳しい文言はそのまま下に出す）。
struct ErrorText: View {
    let title: LocalizedStringKey
    let detail: String?
    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).foregroundColor(.red)
            if let detail { Text(detail).font(.footnote).foregroundColor(.secondary) }
        }
    }
}

extension View {
    /// 招待や npub の入力欄（大文字にしない・直さない・等幅）。
    func keyField() -> some View {
        self.textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .font(.system(.footnote, design: .monospaced))
    }
}
