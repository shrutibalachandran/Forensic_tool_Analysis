import logging
import json
import os
from datetime import datetime
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class ReportGenerator:
    """
    Generates structured forensic intelligence reports from the reconstructed
    conversation data. Supports outputting to both machine-readable JSON 
    and human-readable Markdown formats.
    """

    @staticmethod
    def generate_reports(app_name: str, conversations: Dict[str, Dict[str, Any]], output_dir: str = "forensic_reports"):
        """
        Creates the output directory and generates the specified reports.

        Args:
            app_name (str): Name of the application analyzed (e.g., 'ChatGPT', 'Claude').
            conversations (Dict): The reconstructed conversation data.
            output_dir (str): Base directory to save the reports.
        """
        if not conversations:
            logger.warning(f"No conversation data provided to generate reports for {app_name}.")
            return

        # Create application-specific output directory
        timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
        app_output_dir = os.path.join(output_dir, f"{app_name}_{timestamp_str}")
        
        try:
            os.makedirs(app_output_dir, exist_ok=True)
            logger.info(f"Created forensic report directory: {app_output_dir}")
        except OSError as e:
            logger.error(f"Failed to create report directory {app_output_dir}: {e}")
            return

        # 1. Generate JSON Report
        json_path = os.path.join(app_output_dir, f"{app_name}_recovered_artifacts.json")
        ReportGenerator._generate_json(conversations, json_path)

        # 2. Generate Markdown Report
        md_path = os.path.join(app_output_dir, f"{app_name}_forensic_summary.md")
        ReportGenerator._generate_markdown(app_name, conversations, md_path)

        logger.info(f"Report generation complete for {app_name}.")
        print(f"\n[+] Forensic Reports generated successfully in: {app_output_dir}")

    @staticmethod
    def _generate_json(conversations: Dict[str, Dict[str, Any]], filepath: str):
        """Dumps the full hierarchical conversation dictionary to a JSON file."""
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(conversations, f, indent=4, ensure_ascii=False)
            logger.info(f"Successfully wrote JSON report mapping {len(conversations)} conversations to {filepath}")
        except Exception as e:
            logger.error(f"Error writing JSON report to {filepath}: {e}")

    @staticmethod
    def _generate_markdown(app_name: str, conversations: Dict[str, Dict[str, Any]], filepath: str):
        """Formats the conversations into a readable Markdown document."""
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                # Write Report Header
                f.write(f"# Digital Forensic Extraction Report: {app_name}\n\n")
                f.write(f"**Extraction Date:** {datetime.now().isoformat()}\n")
                f.write(f"**Total Conversations Recovered:** {len(conversations)}\n\n")
                f.write("---\n\n")

                # Iterate through sorted conversations
                for convo_id, data in conversations.items():
                    title = data.get("title", "Unknown Title")
                    create_time = data.get("creation_time")
                    time_str = datetime.fromtimestamp(create_time).isoformat() if create_time else "Unknown"

                    f.write(f"## Conversation: {title}\n")
                    f.write(f"- **ID:** `{convo_id}`\n")
                    f.write(f"- **Created:** `{time_str}`\n")
                    f.write(f"- **Messages:** {len(data.get('messages', []))}\n\n")

                    # Write individual messages
                    for msg in data.get("messages", []):
                        role = msg.get("role", "unknown").capitalize()
                        timestamp = msg.get("timestamp")
                        msg_time = datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S") if timestamp else "Time Unknown"
                        content = msg.get("content", "").replace('\n', '\n> ') # Blockquote formatting for readability

                        f.write(f"### {role} ({msg_time})\n")
                        f.write(f"> {content}\n\n")
                        
                        f.write(f"*(Source: `{msg.get('forensic_source')}`, Method: `{msg.get('extraction_method')}`)*\n\n")

                    f.write("---\n\n")

            logger.info(f"Successfully wrote Markdown report detailing {len(conversations)} conversations to {filepath}")
        except Exception as e:
            logger.error(f"Error writing Markdown report to {filepath}: {e}")
