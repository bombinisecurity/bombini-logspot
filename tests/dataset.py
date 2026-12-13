from functools import lru_cache
from pathlib import Path

from bombini_logspot.detection.triage import build_candidates, group_candidates
from bombini_logspot.ingestion.jsonl import load_jsonl
from bombini_logspot.storage.event_store import EventStore

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "datasets" / "bombini.log"


@lru_cache(maxsize=1)
def load_dataset():
    store = EventStore()
    store.add_many(load_jsonl(DATASET))

    candidates = build_candidates(store)
    groups = group_candidates(store, candidates)

    return store, candidates, groups
