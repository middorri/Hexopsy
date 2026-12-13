"""Turn inferred findings into a JSON schema."""
from protocol_assistant.analysis.length_detection import LengthCandidate
from protocol_assistant.analysis.differential import common_prefix


def infer_schema(
    name: str,
    samples: list[bytes],
    length_field: LengthCandidate | None = None,
) -> dict:
    prefix = common_prefix(samples)
    endianness = length_field.endian if length_field else "big"

    schema: dict = {
        "name": name,
        "samples": len(samples),
        "endianness": endianness,
        "fields": [],
    }

    if prefix:
        schema["fields"].append({
            "name": "prefix",
            "offset": 0,
            "length": len(prefix),
            "type": "bytes",
            "value_hex": prefix.hex(),
        })

    if length_field:
        schema["fields"].append({
            "name": "length",
            "offset": length_field.offset,
            "length": length_field.width,
            "type": f"uint{length_field.width * 8}",
            "semantics": f"{length_field.mode}_length",
        })
        if length_field.mode == "remaining":
            payload_offset = length_field.offset + length_field.width
            schema["fields"].append({
                "name": "payload",
                "offset": payload_offset,
                "type": "bytes",
                "length": "remaining",
            })

    return schema