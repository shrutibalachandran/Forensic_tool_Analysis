import logging
from typing import List, Dict, Any

logger = logging.getLogger(__name__)

class ConversationReconstructor:
    """
    Groups individual json message artifacts by their conversation ID,
    extracts relevant metadata, and sorts the messages chronologically to 
    rebuild the flow of a multi-turn chat.
    """

    @staticmethod
    def reconstruct(merged_artifacts: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        """
        Takes a flat list of deduplicated JSON artifacts and groups them into 
        conversations.

        Args:
            merged_artifacts (List[Dict]): Output from ArtifactMerger.

        Returns:
            Dict[str, Dict]: A dictionary where keys are conversation IDs and 
                             values are the reconstructed conversation objects 
                             containing sorted messages.
        """
        conversations: Dict[str, Dict[str, Any]] = {}
        logger.info(f"Reconstructing conversations from {len(merged_artifacts)} individual artifacts...")

        for artifact in merged_artifacts:
            parsed = artifact.get("parsed_json", {})
            
            # Application agnostic approach: check common keys used by ChatGPT/Claude
            # for conversation IDs
            convo_id = (
                parsed.get("conversation_id") or 
                parsed.get("chat_id") or 
                parsed.get("uuid") or # Sometimes Claude uses uuid at the top level for chats
                "UNKNOWN_ORPHANED_CONVERSATIONS"
            )

            if convo_id not in conversations:
                conversations[convo_id] = {
                    "conversation_id": convo_id,
                    "title": "Unknown Title",
                    "creation_time": None,
                    "messages": []
                }

            # If this artifact is a metadata container (e.g. holds the chat title)
            if "title" in parsed and isinstance(parsed["title"], str):
                conversations[convo_id]["title"] = parsed["title"]
            if "create_time" in parsed:
                conversations[convo_id]["creation_time"] = parsed["create_time"]
            elif "created_at" in parsed:
                conversations[convo_id]["creation_time"] = parsed["created_at"]

            # If this artifact is a message, we extract its core components
            message_obj = ConversationReconstructor._extract_message(parsed, artifact)
            if message_obj:
                conversations[convo_id]["messages"].append(message_obj)

        # Post-process: Sort messages chronologically within each conversation
        for convo_id, convo_data in conversations.items():
            # Sort by timestamp (falling back to 0 if none exists)
            convo_data["messages"].sort(key=lambda x: x.get("timestamp") or 0)

        logger.info(f"Successfully reconstructed {len(conversations)} distinct conversation thread(s).")
        return conversations

    @staticmethod
    def _extract_message(parsed_json: Dict[str, Any], raw_artifact: Dict[str, Any]) -> getattr:
        """
        Attempts to extract a standardized message object from various LLM JSON formats.
        """
        # ChatGPT and Claude structure their messages differently. 
        # We look for common markers like 'role' (user/assistant) and 'text' or 'content'.
        
        # Scenario 1: Typical message block
        role = parsed_json.get("role") or parsed_json.get("author", {}).get("role")
        content = parsed_json.get("content") or parsed_json.get("text")
        
        # Scenario 2: Nested message format (common in ChatGPT)
        if not role and "message" in parsed_json:
            msg = parsed_json.get("message", {})
            role = msg.get("author", {}).get("role")
            
            # Content is often buried in parts
            content_dict = msg.get("content", {})
            if isinstance(content_dict, dict) and "parts" in content_dict:
                parts = content_dict["parts"]
                content = " ".join([str(p) for p in parts])
            elif "text" in msg:
                content = msg["text"]

        if not role and not content:
            # If we can't find clear message indicators, we consider this an unknown block
            # and just attach the raw JSON for the forensic examiner to review.
            return {
                "timestamp": parsed_json.get("create_time") or parsed_json.get("timestamp"),
                "role": "unknown",
                "content": "[Unstructured Data - See Raw]",
                "raw_json_dump": parsed_json,
                "forensic_source": raw_artifact.get("source"),
                "extraction_method": raw_artifact.get("extraction_method")
            }

        return {
            "timestamp": parsed_json.get("create_time") or parsed_json.get("timestamp"),
            "role": str(role).lower() if role else "unknown",
            "content": str(content) if content else "",
            "forensic_source": raw_artifact.get("source"),
            "extraction_method": raw_artifact.get("extraction_method")
        }

if __name__ == "__main__":
    # Standalone execution test showing chronological sorting and grouping
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
    
    mock_merged = [
        {
            "source": "00005.ldb",
            "extraction_method": "regex_heuristic",
            "parsed_json": {
                "conversation_id": "chat-123",
                "create_time": 1700000005,
                "role": "assistant",
                "content": "I am an AI. How can I help?"
            }
        },
        {
            "source": "f_0A0B",
            "extraction_method": "gzip_decompressed",
            "parsed_json": {
                "conversation_id": "chat-123",
                "create_time": 1700000001,
                "title": "Forensic Testing Chat",
                "role": "user",
                "content": "Hello, who are you?"
            }
        }
    ]
    
    results = ConversationReconstructor.reconstruct(mock_merged)
    import json
    print(f"\nReconstructed Chat:")
    print(json.dumps(results, indent=2))
