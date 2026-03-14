import logging
import hashlib
import json
from typing import List, Dict, Any

logger = logging.getLogger(__name__)

class ArtifactMerger:
    """
    Handles the forensic deduplication and merging of artifacts extracted 
    from different sources (LevelDB vs Cache). Since a single LLM conversation 
    message might be written to the active LevelDB and simultaneously stored 
    in the disk cache, this module ensures we don't present duplicate records 
    in the final report.
    """

    @staticmethod
    def merge(leveldb_artifacts: List[Dict[str, Any]], cache_artifacts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Combines artifacts from all extraction sources and deduplicates them 
        based on their unique identifying attributes.

        Args:
            leveldb_artifacts (List[Dict]): Parsed artifacts from LevelDB.
            cache_artifacts (List[Dict]): Parsed artifacts from Cache.

        Returns:
            List[Dict]: A unified, deduplicated list of artifacts.
        """
        all_artifacts = leveldb_artifacts + cache_artifacts
        
        if not all_artifacts:
            logger.info("No artifacts available to merge.")
            return []

        logger.info(f"Initiating deduplication of {len(all_artifacts)} total extracted artifacts...")
        
        # We use a dictionary to keep only unique artifacts.
        # The key is a hash of the core JSON content to ensure structural uniqueness.
        unique_registry: Dict[str, Dict[str, Any]] = {}
        duplicates_removed = 0

        for artifact in all_artifacts:
            parsed_json = artifact.get("parsed_json")
            if not parsed_json:
                continue

            # We use the 'id' or 'message_id' if available in the JSON, 
            # otherwise we fall back to hashing the entire JSON object deterministically
            unique_id = parsed_json.get("id") or parsed_json.get("message_id")
            
            if not unique_id:
                # Deterministic hash of the JSON content
                json_str = json.dumps(parsed_json, sort_keys=True)
                unique_id = hashlib.sha256(json_str.encode('utf-8')).hexdigest()

            if unique_id in unique_registry:
                # Future expansion: If timestamps are present, we could write logic
                # to keep the "newest" version. For this MVP, we just keep the first occurrence.
                duplicates_removed += 1
                logger.debug(f"Removed duplicate artifact ID: {unique_id}")
            else:
                unique_registry[unique_id] = artifact

        merged_list = list(unique_registry.values())
        logger.info(f"Merging complete. Kept {len(merged_list)} unique artifacts. Filtered {duplicates_removed} duplicates.")
        
        return merged_list

if __name__ == "__main__":
    # Standalone execution test showing deduplication
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
    
    # Mocking a situation where the exact same message was found in LevelDB and Cache
    mock_ldb = [{
        "source": "00005.ldb",
        "parsed_json": {"id": "msg_123", "text": "Hello world"}
    }]
    mock_cache = [{
        "source": "f_00001a",
        "parsed_json": {"id": "msg_123", "text": "Hello world"}
    }]
    
    results = ArtifactMerger.merge(mock_ldb, mock_cache)
    print(f"\nFinal merged count (Should be 1): {len(results)}")
