from dataclasses import dataclass

MIB = 1024 * 1024


@dataclass(frozen=True, slots=True)
class Limits:
    max_file_bytes: int = 256 * MIB
    max_json_document_bytes: int = 64 * MIB
    max_record_bytes: int = 8 * MIB
    max_text_chars: int = 65536
    max_depth: int = 64
    max_nodes_per_record: int = 200_000
    max_children_kept: int = 10_000
    max_results: int = 500_000
    max_location_chars: int = 2048
    max_names_per_result: int = 100
    max_name_chars: int = 200
