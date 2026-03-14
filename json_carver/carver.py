import logging
import json
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)

class JSONCarver:
    """
    Takes heuristic text blocks carved from LevelDB or Cache files and enforces
    strict JSON structural validity. This includes repairing truncated strings 
    and resolving brace-balancing issues common in raw binary extraction.
    """

    @staticmethod
    def carve_and_parse(raw_artifacts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Processes a list of raw string artifacts. Attempts to parse each as JSON.
        If strict parsing fails, it attempts forensic brace-balancing to extract 
        the largest valid JSON object from the string.

        Args:
            raw_artifacts (List[Dict]): Output from LevelDBParser or CacheParser.

        Returns:
            List[Dict]: A refined list of artifacts where the 'parsed_json' key 
                        contains the structued Python dictionary, and invalid 
                        artifacts are discarded.
        """
        valid_artifacts = []
        logger.info(f"Initiating JSON carving on {len(raw_artifacts)} raw heuristic blocks...")

        for artifact in raw_artifacts:
            raw_text = artifact.get("raw_data", "")
            
            if not raw_text:
                continue

            # Attempt 1: Strict JSON parse of the raw heuristic block
            parsed = JSONCarver._try_parse(raw_text)
            
            if parsed:
                artifact["parsed_json"] = parsed
                valid_artifacts.append(artifact)
                continue

            # Attempt 2: Brace balancing. If the string contains garbage at the end
            # (common with regex extraction on raw binary boundaries), we find the 
            # bounds of the primary JSON object.
            balanced_text = JSONCarver._brace_balance(raw_text)
            if balanced_text:
                parsed = JSONCarver._try_parse(balanced_text)
                if parsed:
                    artifact["raw_data"] = balanced_text # Update with the clean version
                    artifact["parsed_json"] = parsed
                    artifact["extraction_method"] += "_brace_balanced"
                    valid_artifacts.append(artifact)
                    continue
                    
            logger.debug(f"Failed to extract valid JSON from block at offset {artifact.get('offset')} in {artifact.get('source')}")

        logger.info(f"JSON carving complete. Successfully recovered {len(valid_artifacts)} structurally valid JSON objects.")
        return valid_artifacts

    @staticmethod
    def _try_parse(text: str) -> Optional[Dict[str, Any]]:
        """Safely attempts to parse text to a JSON dictionary."""
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
        return None

    @staticmethod
    def _brace_balance(text: str) -> Optional[str]:
        """
        Finds the first '{' and recursively balances braces until the object is closed.
        Crucial for parsing raw binary dumps where strings don't have null terminators.
        """
        start_idx = text.find('{')
        if start_idx == -1:
            return None

        brace_count = 0
        in_string = False
        escape_char = False

        for i in range(start_idx, len(text)):
            char = text[i]

            # Handle string boundaries and escapes to not count braces inside strings
            if in_string:
                if escape_char:
                    escape_char = False
                elif char == '\\':
                    escape_char = True
                elif char == '"':
                    in_string = False
                continue
            
            if char == '"':
                in_string = True
            elif char == '{':
                brace_count += 1
            elif char == '}':
                brace_count -= 1
                
                # If we've closed the outermost brace, we found the object!
                if brace_count == 0:
                    return text[start_idx:i+1]

        # If we reach here, the JSON object was truncated in the binary file
        return None

if __name__ == "__main__":
    # Standalone execution test showing repairing of binary garbage
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
    
    # Simulate a regex heuristic grab that includes binary garbage at the end
    raw_artifacts = [{
        "source": "dummy.log",
        "offset": 1024,
        "raw_data": '{"id": "123", "text": "hello"}__BINARY_GARBAGE__\x00\x01',
        "extraction_method": "regex_heuristic"
    }]
    
    results = JSONCarver.carve_and_parse(raw_artifacts)
    
    if results:
        print("\nSuccessfully Carved:")
        print(f"Cleaned String: {results[0]['raw_data']}")
        print(f"Parsed Dict:    {results[0]['parsed_json']}")
        print(f"Method:         {results[0]['extraction_method']}")
    else:
        print("Carving failed.")
