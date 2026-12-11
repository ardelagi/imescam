"""List Gemini models available to YOUR API key and optionally probe vision + structured output.

Usage (inside the container, uses .env):
    docker compose run --rm ime-anti-scam python scripts/check_models.py
    docker compose run --rm ime-anti-scam python scripts/check_models.py --probe
    docker compose run --rm ime-anti-scam python scripts/check_models.py --probe --model <model-id>

Nothing here is hard-coded: pick a model ID from the printed list and set GEMINI_MODEL.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--probe", action="store_true", help="send a tiny test image to check vision + JSON output")
    parser.add_argument("--model", default=os.environ.get("GEMINI_MODEL", ""), help="model to probe")
    parser.add_argument("--filter", default="flash", help="only list models containing this text ('' = all)")
    args = parser.parse_args()

    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        print("GEMINI_API_KEY is not set.", file=sys.stderr)
        return 2

    from google import genai
    from google.genai import types

    client = genai.Client(api_key=api_key)
    print(f"google-genai SDK version: {genai.__version__}\n")
    print("Models supporting generateContent:")
    found = 0
    for model in client.models.list():
        actions = model.supported_actions or []
        if "generateContent" not in actions:
            continue
        name = (model.name or "").removeprefix("models/")
        if args.filter and args.filter.lower() not in name.lower():
            continue
        found += 1
        print(f"  - {name:45s} input_tokens={model.input_token_limit} output_tokens={model.output_token_limit}")
    if not found:
        print("  (none matched - try --filter '')")

    if not args.probe:
        print("\nRun with --probe to verify image (vision) input and structured JSON output for GEMINI_MODEL.")
        return 0
    if not args.model:
        print("\nSet GEMINI_MODEL or pass --model to probe.", file=sys.stderr)
        return 2

    from PIL import Image, ImageDraw

    img = Image.new("RGB", (256, 128), "white")
    ImageDraw.Draw(img).text((20, 50), "FREE NITRO - CLAIM NOW", fill="black")
    buf = io.BytesIO()
    img.save(buf, format="JPEG")

    schema = {"type": "object", "properties": {"text_in_image": {"type": "string"},
                                               "is_image_readable": {"type": "boolean"}},
              "required": ["text_in_image", "is_image_readable"]}
    print(f"\nProbing model '{args.model}' with an image + JSON schema ...")
    try:
        response = client.models.generate_content(
            model=args.model,
            contents=[types.Part.from_text(text="Read the text in this image."),
                      types.Part.from_bytes(data=buf.getvalue(), mime_type="image/jpeg")],
            config=types.GenerateContentConfig(response_mime_type="application/json", response_json_schema=schema),
        )
        data = json.loads(response.text)
        print(f"  structured output: OK -> {data}")
        ok = "NITRO" in str(data.get("text_in_image", "")).upper()
        print(f"  vision: {'OK' if ok else 'UNCERTAIN (text not recognized)'}")
        return 0 if ok else 1
    except Exception as exc:  # noqa: BLE001
        print(f"  probe failed: {type(exc).__name__}: {str(exc)[:300]}")
        print("  If the error mentions the schema, set GEMINI_STRUCTURED_OUTPUT=false (JSON mode fallback).")
        return 1


if __name__ == "__main__":
    sys.exit(main())
