"""Image validation, perceptual hashing and AI-safe re-encoding.

Images are processed fully in memory (no user-controlled paths ever touch the
filesystem). Pillow decompression-bomb protection is enforced and all CPU work
is meant to run in a worker thread (``asyncio.to_thread``).
"""

from __future__ import annotations

import io
import time
import warnings

import imagehash
from PIL import Image, ImageOps, UnidentifiedImageError

from app.core.models import ImageHashes, ProcessedImage

ALLOWED_FORMATS = {"PNG", "JPEG", "GIF", "WEBP", "BMP"}
ALLOWED_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp")
MIN_SIDE = 16


def looks_like_image(filename: str, content_type: str | None) -> bool:
    if content_type and content_type.lower().startswith("image/"):
        return True
    return filename.lower().endswith(ALLOWED_EXTENSIONS)


def compute_hashes(img: Image.Image) -> ImageHashes:
    return ImageHashes(phash=str(imagehash.phash(img)), dhash=str(imagehash.dhash(img)))


def hamming(a: str, b: str) -> int:
    return imagehash.hex_to_hash(a) - imagehash.hex_to_hash(b)


def is_valid_hash_hex(value: str) -> bool:
    if len(value) != 16:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return True


class ImageScanner:
    def __init__(self, max_bytes: int, max_pixels: int, ai_max_side: int = 1024) -> None:
        self.max_bytes = max_bytes
        self.max_pixels = max_pixels
        self.ai_max_side = ai_max_side

    def process(self, data: bytes, filename: str, content_type: str | None, *, for_ai: bool = True) -> ProcessedImage:
        started = time.perf_counter()
        result = ProcessedImage(filename=filename, size_bytes=len(data), content_type=content_type)
        try:
            self._process(data, result, for_ai)
        except Image.DecompressionBombError:
            result.error = "decompression_bomb"
        except (UnidentifiedImageError, OSError, SyntaxError, ValueError):
            result.error = "invalid_image"
        except Exception:  # noqa: BLE001
            result.error = "processing_error"
        result.duration_ms = round((time.perf_counter() - started) * 1000, 2)
        return result

    def _process(self, data: bytes, result: ProcessedImage, for_ai: bool) -> None:
        if not data:
            result.error = "empty_file"
            return
        if len(data) > self.max_bytes:
            result.error = "too_large"
            return
        Image.MAX_IMAGE_PIXELS = self.max_pixels
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            # 1) verify structure without decoding pixels
            with Image.open(io.BytesIO(data)) as probe:
                fmt = (probe.format or "").upper()
                if fmt not in ALLOWED_FORMATS:
                    result.error = "unsupported_format"
                    return
                width, height = probe.size
                result.image_format, result.width, result.height = fmt, width, height
                if width * height > self.max_pixels:
                    result.error = "too_many_pixels"
                    return
                if width < MIN_SIDE or height < MIN_SIDE:
                    result.error = "too_small"
                    return
                probe.verify()
            # 2) decode (first frame for animations), normalize orientation & mode
            with Image.open(io.BytesIO(data)) as img:
                img.seek(0)
                frame = ImageOps.exif_transpose(img.convert("RGBA"))
                background = Image.new("RGB", frame.size, (255, 255, 255))
                background.paste(frame, mask=frame.split()[-1])
                rgb = background
            result.hashes = compute_hashes(rgb)
            if for_ai:
                result.ai_jpeg = self._encode_for_ai(rgb)

    def _encode_for_ai(self, img: Image.Image) -> bytes:
        """Downscale and re-encode as JPEG: strips metadata/EXIF and bounds upload size."""
        copy = img.copy()
        copy.thumbnail((self.ai_max_side, self.ai_max_side), Image.Resampling.LANCZOS)
        out = io.BytesIO()
        copy.save(out, format="JPEG", quality=85, optimize=True)
        return out.getvalue()
