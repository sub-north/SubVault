import { isWindowsNativeVault } from '../lib/windowsHello';
import { Camera, ImageUp, X } from 'lucide-react';
import React, { useEffect, useRef, useState } from 'react';
import { decodeQrFromImageFile, decodeQrFromVideoFrame } from '../lib/qrUtils';

interface QrScannerModalProps {
  title: string;
  subtitle?: string;
  onScan: (rawText: string) => void;
  onClose: () => void;
}

export const QrScannerModal: React.FC<QrScannerModalProps> = ({
  title,
  subtitle,
  onScan,
  onClose,
}) => {
  const native = isWindowsNativeVault();
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [cameraActive, setCameraActive] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [manualText, setManualText] = useState('');

  useEffect(() => {
    if (native) return;
    let stream: MediaStream | null = null;
    let rafId = 0;
    let stopped = false;

    async function startCamera() {
      if (!navigator.mediaDevices?.getUserMedia) {
        setError('Live camera unavailable here—upload a QR image or paste the code below.');
        return;
      }
      try {
        stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: 'environment' } },
          audio: false,
        });
        if (stopped) {
          stream.getTracks().forEach((t) => t.stop());
          return;
        }
        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          await videoRef.current.play();
          setCameraActive(true);
          setError(null);

          const tick = () => {
            if (stopped) return;
            if (videoRef.current && canvasRef.current) {
              const decoded = decodeQrFromVideoFrame(videoRef.current, canvasRef.current);
              if (decoded) {
                stopped = true;
                stream?.getTracks().forEach((t) => t.stop());
                onScan(decoded);
                return;
              }
            }
            rafId = requestAnimationFrame(tick);
          };
          rafId = requestAnimationFrame(tick);
        }
      } catch {
        setError('Camera permission declined or unavailable. Upload a QR screenshot or paste below.');
      }
    }

    startCamera();

    return () => {
      stopped = true;
      cancelAnimationFrame(rafId);
      stream?.getTracks().forEach((t) => t.stop());
    };
  }, [native, onScan]);

  const handleImagePick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    try {
      const decoded = await decodeQrFromImageFile(file);
      onScan(decoded);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not read QR code from image.');
    }
  };

  return (
    <div
      className="vault-qr-overlay fixed inset-0 z-50 flex items-end justify-center bg-black/70 p-4 backdrop-blur-sm sm:items-center"
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <div className="vault-qr-card w-full max-w-md rounded-2xl border border-slate-200 bg-white p-5 shadow-2xl dark:border-slate-700/70 dark:bg-slate-900">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h3 className="text-lg font-semibold text-slate-900 dark:text-white">{title}</h3>
            {subtitle && !native && (
              <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{subtitle}</p>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="flex min-h-[44px] min-w-[44px] items-center justify-center rounded-xl text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800"
            aria-label="Close scanner"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {!native && <div className="mt-4 overflow-hidden rounded-xl border border-slate-200 bg-slate-950 dark:border-slate-800">
          <div className="relative aspect-square max-h-64 w-full">
            <video
              ref={videoRef}
              playsInline
              muted
              className={`h-full w-full object-cover ${cameraActive ? 'opacity-100' : 'opacity-20'}`}
            />
            <canvas ref={canvasRef} className="hidden" />
            {!cameraActive && (
              <div className="absolute inset-0 flex flex-col items-center justify-center p-4 text-center text-slate-300">
                <Camera className="mb-2 h-8 w-8 text-teal-400" />
                <span className="text-sm font-medium">Camera viewfinder</span>
                <span className="mt-1 text-xs text-slate-400">
                  Or upload a QR screenshot from your Photos
                </span>
              </div>
            )}
          </div>
        </div>}

        {error && (
          <p className="mt-3 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
            {error}
          </p>
        )}

        <div className="mt-4 flex flex-col gap-3">
          <input
            ref={fileInputRef}
            type="file"
            accept="image/*"
            onChange={handleImagePick}
            className="hidden"
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex min-h-[44px] w-full items-center justify-center gap-2 rounded-xl border border-slate-300 bg-slate-50 px-4 py-2.5 text-sm font-medium text-slate-800 transition-colors hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
          >
            <ImageUp className="h-4 w-4 text-teal-500" />
            <span>Upload QR Screenshot / Image</span>
          </button>

          <div className="border-t border-slate-200 pt-3 dark:border-slate-800">
            <label className="block text-xs font-medium text-slate-600 dark:text-slate-400">
              Or paste QR text / link manually
            </label>
            <div className="mt-1.5 flex gap-2">
              <input
                type="text"
                value={manualText}
                onChange={(e) => setManualText(e.target.value)}
                placeholder="Paste QR text here"
                aria-label="QR text or link" className="min-w-0 min-h-[44px] flex-1 rounded-xl border border-slate-300 bg-white px-3 text-sm text-slate-900 placeholder:text-slate-400 focus:border-teal-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              />
              <button
                type="button"
                disabled={!manualText.trim()}
                onClick={() => onScan(manualText.trim())}
                className="min-h-[44px] rounded-xl bg-teal-600 px-4 text-sm font-semibold text-white transition-colors hover:bg-teal-500 disabled:opacity-40 whitespace-nowrap shrink-0"
              >
                Use
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
