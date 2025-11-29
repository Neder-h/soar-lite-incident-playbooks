#!/usr/bin/env python3
"""
SOAR-lite Incident Playbook Engine

A lightweight, educational SOAR-like engine for incident response.

Usage:
    python3 -m engine.soar_engine --events events/sample_events.json --playbooks-dir playbooks/

Features:
    - Load security events from JSON/JSONL files
    - Load incident response playbooks from YAML files
    - Match events to playbooks based on triggers
    - Create case folders with event data and execution logs
"""

import argparse
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger(__name__)

# Severity level mapping for comparison
SEVERITY_LEVELS: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4
}

# Required keys for playbook validation
PLAYBOOK_REQUIRED_KEYS = {"id", "name", "trigger", "steps"}


def severity_to_level(severity: str) -> int:
    """
    Convert a severity string to a numeric level.
    
    Args:
        severity: Severity string (low, medium, high, critical).
        
    Returns:
        Numeric severity level (1-4). Returns 1 for unknown values.
    """
    return SEVERITY_LEVELS.get(severity.lower(), 1)


def load_events(path: Path) -> list[dict]:
    """
    Load events from a JSON or JSONL file.
    
    Args:
        path: Path to the JSON or JSONL file containing events.
        
    Returns:
        A list of event dictionaries.
        
    Raises:
        FileNotFoundError: If the events file does not exist.
        json.JSONDecodeError: If the file contains invalid JSON.
    """
    logger.info(f"Loading events from: {path}")
    
    if not path.exists():
        raise FileNotFoundError(f"Events file not found: {path}")
    
    content = path.read_text(encoding="utf-8").strip()
    
    # Try parsing as JSON array first
    try:
        data = json.loads(content)
        if isinstance(data, list):
            events = data
        else:
            events = [data]
        logger.info(f"Loaded {len(events)} events (JSON format)")
        return events
    except json.JSONDecodeError:
        pass
    
    # Try JSONL format (one JSON object per line)
    events = []
    for line_num, line in enumerate(content.split("\n"), start=1):
        line = line.strip()
        if line:
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as e:
                logger.warning(f"Skipping invalid JSON at line {line_num}: {e}")
    
    logger.info(f"Loaded {len(events)} events (JSONL format)")
    return events


def normalize_trigger(trigger: dict | None) -> dict:
    """
    Normalize a playbook trigger by filling in missing fields with defaults.
    
    Args:
        trigger: The trigger dictionary from a playbook (may be None).
        
    Returns:
        A normalized trigger dictionary with all fields present.
        
    Default values:
        - any_tags: [] (empty list = no restriction)
        - all_tags: [] (empty list = no restriction)
        - min_severity: "low" (lowest level = no restriction)
        - event_types: [] (empty list = no restriction)
    """
    if trigger is None:
        trigger = {}
    
    return {
        "any_tags": trigger.get("any_tags", []),
        "all_tags": trigger.get("all_tags", []),
        "min_severity": trigger.get("min_severity", "low"),
        "event_types": trigger.get("event_types", []),
    }


def validate_playbook(playbook: dict, source_file: str) -> bool:
    """
    Validate that a playbook has all required keys.
    
    Args:
        playbook: The playbook dictionary to validate.
        source_file: Path to the source file (for error messages).
        
    Returns:
        True if valid, False otherwise.
    """
    missing_keys = PLAYBOOK_REQUIRED_KEYS - set(playbook.keys())
    
    if missing_keys:
        logger.warning(
            f"Playbook {source_file} missing required keys: {missing_keys}. Skipping."
        )
        return False
    
    # Validate trigger is a dict
    if not isinstance(playbook.get("trigger"), dict) and playbook.get("trigger") is not None:
        logger.warning(
            f"Playbook {source_file} has invalid trigger (must be dict or null). Skipping."
        )
        return False
    
    # Validate steps is a list
    if not isinstance(playbook.get("steps"), list):
        logger.warning(
            f"Playbook {source_file} has invalid steps (must be a list). Skipping."
        )
        return False
    
    return True


def load_playbooks(playbooks_dir: Path) -> list[dict]:
    """
    Load all playbook YAML files from the specified directory.
    
    Iterates over all .yml/.yaml files, parses them with yaml.safe_load,
    validates required keys (id, name, trigger, steps), and normalizes
    trigger fields with sensible defaults.
    
    Args:
        playbooks_dir: Path to the directory containing .yml/.yaml playbook files.
        
    Returns:
        A list of validated and normalized playbook dictionaries.
        
    Raises:
        FileNotFoundError: If the playbooks directory does not exist.
    """
    logger.info(f"Loading playbooks from: {playbooks_dir}")
    
    if not playbooks_dir.exists():
        raise FileNotFoundError(f"Playbooks directory not found: {playbooks_dir}")
    
    playbooks = []
    
    # Find all .yml and .yaml files
    yaml_files = list(playbooks_dir.glob("*.yml")) + list(playbooks_dir.glob("*.yaml"))
    logger.debug(f"Found {len(yaml_files)} YAML files")
    
    for yaml_file in yaml_files:
        try:
            content = yaml_file.read_text(encoding="utf-8")
            playbook = yaml.safe_load(content)
            
            if not playbook:
                logger.warning(f"Empty playbook file: {yaml_file}. Skipping.")
                continue
            
            # Validate required keys
            if not validate_playbook(playbook, str(yaml_file)):
                continue
            
            # Normalize trigger fields
            playbook["trigger"] = normalize_trigger(playbook.get("trigger"))
            
            # Add metadata
            playbook["_source_file"] = str(yaml_file)
            
            playbooks.append(playbook)
            logger.debug(
                f"Loaded playbook: {playbook['id']} from {yaml_file.name} "
                f"(trigger: {playbook['trigger']})"
            )
            
        except yaml.YAMLError as e:
            logger.warning(f"Failed to parse playbook {yaml_file}: {e}")
        except Exception as e:
            logger.warning(f"Error loading playbook {yaml_file}: {e}")
    
    logger.info(f"Loaded {len(playbooks)} valid playbooks")
    return playbooks


def trigger_matches_event(trigger: dict, event: dict) -> bool:
    """
    Check if a playbook trigger matches an event.
    
    Matching rules:
        - any_tags: Event must have at least one of these tags (OR logic).
                   Empty list = no restriction.
        - all_tags: Event must have all of these tags (AND logic).
                   Empty list = no restriction.
        - min_severity: Event severity must be >= this level.
                       "low" = no restriction (matches everything).
        - event_types: Event's event_type must be in this list.
                      Empty list = no restriction.
    
    All conditions are combined with AND logic (all must pass).
    
    Args:
        trigger: Normalized trigger dictionary from a playbook.
        event: The event dictionary to match against.
        
    Returns:
        True if the event matches all trigger conditions, False otherwise.
    """
    event_tags = set(event.get("tags", []))
    event_severity = event.get("severity", "low").lower()
    event_type = event.get("event_type", "")
    
    # Check any_tags: event must have at least one of these tags
    any_tags = trigger.get("any_tags", [])
    if any_tags:
        if not event_tags.intersection(set(any_tags)):
            return False
    
    # Check all_tags: event must have all of these tags
    all_tags = trigger.get("all_tags", [])
    if all_tags:
        if not set(all_tags).issubset(event_tags):
            return False
    
    # Check min_severity: event severity must be >= trigger severity
    min_severity = trigger.get("min_severity", "low")
    if severity_to_level(event_severity) < severity_to_level(min_severity):
        return False
    
    # Check event_types: event's event_type must be in the list
    event_types = trigger.get("event_types", [])
    if event_types:
        if event_type not in event_types:
            return False
    
    return True


def match_playbooks(event: dict, playbooks: list[dict]) -> list[dict]:
    """
    Find all playbooks that should be triggered for a given event.
    
    Tests each playbook's trigger against the event's tags, severity,
    and event_type. Returns all playbooks whose triggers match.
    
    Args:
        event: The event dictionary to match against.
        playbooks: List of all available playbook dictionaries.
        
    Returns:
        A list of playbooks whose triggers match the event.
    """
    event_id = event.get("id", "unknown")
    logger.debug(f"Matching playbooks for event: {event_id}")
    
    matched = []
    
    for playbook in playbooks:
        playbook_id = playbook.get("id", "unknown")
        trigger = playbook.get("trigger", {})
        
        if trigger_matches_event(trigger, event):
            matched.append(playbook)
            logger.debug(f"  -> Playbook '{playbook_id}' matched")
        else:
            logger.debug(f"  -> Playbook '{playbook_id}' did not match")
    
    # Log matched playbook IDs at INFO level
    if matched:
        matched_ids = [pb.get("id", "unknown") for pb in matched]
        logger.info(f"Event '{event_id}' matched {len(matched)} playbook(s): {matched_ids}")
    else:
        logger.info(f"Event '{event_id}' matched 0 playbooks")
    
    return matched


def _get_timestamp() -> str:
    """
    Get the current UTC timestamp in ISO 8601 format.
    
    Returns:
        Timestamp string like "2025-11-29T15:30:45Z".
    """
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _append_to_case_log(case_dir: Path, message: str) -> None:
    """
    Append a timestamped message to the case.log file.
    
    Args:
        case_dir: Path to the case directory.
        message: Message to append (timestamp will be prepended).
    """
    log_file = case_dir / "case.log"
    timestamp = _get_timestamp()
    log_line = f"[{timestamp}] {message}\n"
    
    with log_file.open("a", encoding="utf-8") as f:
        f.write(log_line)


def _expand_params(params: dict, event: dict) -> dict:
    """
    Expand string parameters with event field values using .format().
    
    Args:
        params: Dictionary of action parameters.
        event: Event dictionary with field values.
        
    Returns:
        New dictionary with string values formatted using event fields.
        
    Example:
        >>> _expand_params({"text": "Host {host} from {ip}"}, {"host": "srv1", "ip": "1.2.3.4"})
        {"text": "Host srv1 from 1.2.3.4"}
    """
    expanded = {}
    for key, value in params.items():
        if isinstance(value, str):
            try:
                expanded[key] = value.format(**event)
            except KeyError as e:
                # If a placeholder doesn't exist in event, leave it as-is
                logger.warning(f"Missing event field for placeholder: {e}")
                expanded[key] = value
        else:
            expanded[key] = value
    return expanded


def run_playbook_for_event(event: dict, playbook: dict, cases_dir: Path) -> None:
    """
    Execute a playbook for a given event.
    
    Creates a case directory, saves event data, initializes case metadata,
    and executes each step in the playbook sequentially.
    
    Args:
        event: The event dictionary to process.
        playbook: The playbook dictionary to execute.
        cases_dir: Path to the directory where case folders will be created.
        
    Returns:
        None
        
    Side effects:
        - Creates case directory: cases_dir/case-<event_id>-<playbook_id>-<timestamp>/
        - Writes event.json with the original event data
        - Writes case_meta.json with case metadata
        - Writes case.log with execution logs
        - Executes each playbook step via action handlers
    """
    # Import here to avoid circular imports
    from engine.actions import get_action_handler
    
    event_id = event.get("id", "unknown")
    playbook_id = playbook.get("id", "unknown")
    playbook_name = playbook.get("name", "Unknown Playbook")
    
    # Generate unique case ID: case-<event_id>-<playbook_id>-<YYYYMMDDHHMMSS>
    timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    case_id = f"case-{event_id}-{playbook_id}-{timestamp_str}"
    
    # Create case directory
    case_dir = cases_dir / case_id
    case_dir.mkdir(parents=True, exist_ok=True)
    
    logger.info(f"Created case: {case_id}")
    
    # Save event.json
    event_file = case_dir / "event.json"
    event_file.write_text(json.dumps(event, indent=2), encoding="utf-8")
    logger.debug(f"Saved event to: {event_file}")
    
    # Create case_meta.json
    created_at = _get_timestamp()
    case_meta = {
        "case_id": case_id,
        "playbook_id": playbook_id,
        "playbook_name": playbook_name,
        "event_id": event_id,
        "created_at": created_at,
        "status": "OPEN",
        "steps_executed": [],
        "steps_total": len(playbook.get("steps", [])),
    }
    
    meta_file = case_dir / "case_meta.json"
    meta_file.write_text(json.dumps(case_meta, indent=2), encoding="utf-8")
    logger.debug(f"Saved case metadata to: {meta_file}")
    
    # Initialize case.log with creation message
    _append_to_case_log(
        case_dir,
        f"Case created for event '{event_id}' with playbook '{playbook_id}' ({playbook_name})"
    )
    
    # Execute each step in the playbook
    steps = playbook.get("steps", [])
    steps_succeeded = 0
    steps_failed = 0
    
    for step_index, step in enumerate(steps, start=1):
        step_id = step.get("id", f"step_{step_index}")
        action_name = step.get("action", "")
        params = step.get("params", {})
        
        _append_to_case_log(case_dir, f"[STEP {step_index}/{len(steps)}] Starting step '{step_id}' (action: {action_name})")
        logger.debug(f"Executing step {step_id} (action: {action_name})")
        
        try:
            # Get the action handler
            handler = get_action_handler(action_name)
            
            # Expand params with event fields and add step_id
            expanded_params = _expand_params(params, event)
            expanded_params["step_id"] = step_id
            
            # Execute the action
            handler(event, case_dir, expanded_params)
            
            # Log success
            _append_to_case_log(case_dir, f"[STEP {step_index}/{len(steps)}] Step '{step_id}' completed successfully")
            logger.debug(f"Step '{step_id}' completed successfully")
            steps_succeeded += 1
            
            # Update case_meta.json with step execution
            case_meta["steps_executed"].append({
                "step_id": step_id,
                "action": action_name,
                "status": "SUCCESS",
                "executed_at": _get_timestamp()
            })
            
        except ValueError as e:
            # Unknown action
            error_msg = f"Unknown action '{action_name}': {e}"
            _append_to_case_log(case_dir, f"[STEP {step_index}/{len(steps)}] Step '{step_id}' FAILED: {error_msg}")
            logger.error(f"Step '{step_id}' failed: {error_msg}")
            steps_failed += 1
            
            case_meta["steps_executed"].append({
                "step_id": step_id,
                "action": action_name,
                "status": "FAILED",
                "error": error_msg,
                "executed_at": _get_timestamp()
            })
            
        except Exception as e:
            # Any other exception from action execution
            error_msg = f"{type(e).__name__}: {e}"
            _append_to_case_log(case_dir, f"[STEP {step_index}/{len(steps)}] Step '{step_id}' FAILED: {error_msg}")
            logger.error(f"Step '{step_id}' failed with exception: {error_msg}")
            steps_failed += 1
            
            case_meta["steps_executed"].append({
                "step_id": step_id,
                "action": action_name,
                "status": "FAILED",
                "error": error_msg,
                "executed_at": _get_timestamp()
            })
    
    # Final summary
    _append_to_case_log(
        case_dir,
        f"Playbook execution completed: {steps_succeeded}/{len(steps)} steps succeeded, {steps_failed} failed"
    )
    
    # Update case_meta.json with final status
    case_meta["completed_at"] = _get_timestamp()
    case_meta["steps_succeeded"] = steps_succeeded
    case_meta["steps_failed"] = steps_failed
    
    if steps_failed > 0:
        case_meta["execution_status"] = "COMPLETED_WITH_ERRORS"
    else:
        case_meta["execution_status"] = "COMPLETED"
    
    meta_file.write_text(json.dumps(case_meta, indent=2), encoding="utf-8")
    
    logger.info(f"Case {case_id}: {steps_succeeded}/{len(steps)} steps succeeded")


def main() -> None:
    """
    CLI entry point for the SOAR-lite engine.
    
    Parses command-line arguments, loads events and playbooks,
    matches them, and executes the appropriate playbooks.
    """
    parser = argparse.ArgumentParser(
        prog="soar_engine",
        description="SOAR-lite Incident Playbook Engine - A lightweight incident response automation tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    python3 -m engine.soar_engine --events events/sample_events.json --playbooks-dir playbooks/
    python3 -m engine.soar_engine --events alerts.jsonl --playbooks-dir ./my_playbooks --cases-dir ./output
        """
    )
    
    parser.add_argument(
        "--events",
        type=Path,
        required=True,
        help="Path to a JSON or JSONL file containing events"
    )
    
    parser.add_argument(
        "--playbooks-dir",
        type=Path,
        required=True,
        help="Path to a directory containing .yml/.yaml playbook files"
    )
    
    parser.add_argument(
        "--cases-dir",
        type=Path,
        default=Path("./cases"),
        help="Path to directory where case folders will be created (default: ./cases)"
    )
    
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose (DEBUG) logging"
    )
    
    args = parser.parse_args()
    
    # Set logging level
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
        logger.debug("Verbose logging enabled")
    
    print("=" * 60)
    print("SOAR-lite Incident Playbook Engine")
    print("=" * 60)
    print()
    
    try:
        # Load events
        events = load_events(args.events)
        
        # Load playbooks
        playbooks = load_playbooks(args.playbooks_dir)
        
        if not events:
            logger.warning("No events to process")
            print("\nSummary: 0 events processed, 0 playbook runs triggered")
            return
        
        if not playbooks:
            logger.warning("No playbooks loaded")
            print("\nSummary: 0 events processed, 0 playbook runs triggered")
            return
        
        # Ensure cases directory exists
        args.cases_dir.mkdir(parents=True, exist_ok=True)
        logger.info(f"Cases will be saved to: {args.cases_dir.absolute()}")
        
        print()
        print("-" * 60)
        print("Processing Events")
        print("-" * 60)
        
        # Track statistics
        events_processed = 0
        playbook_runs = 0
        
        # Process each event
        for event in events:
            event_id = event.get("id", "unknown")
            logger.info(f"Processing event: {event_id}")
            events_processed += 1
            
            # Find matching playbooks
            matched_playbooks = match_playbooks(event, playbooks)
            
            if not matched_playbooks:
                logger.info(f"No matching playbooks for event {event_id}")
                continue
            
            # Run each matching playbook
            for playbook in matched_playbooks:
                run_playbook_for_event(event, playbook, args.cases_dir)
                playbook_runs += 1
        
        # Print summary
        print()
        print("=" * 60)
        print(f"Summary: {events_processed} events processed, {playbook_runs} playbook runs triggered")
        print(f"Cases saved in: {args.cases_dir.absolute()}")
        print("=" * 60)
        
    except FileNotFoundError as e:
        logger.error(str(e))
        sys.exit(1)
    except Exception as e:
        logger.exception(f"Unexpected error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
