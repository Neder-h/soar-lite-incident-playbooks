"""
SOAR-lite Action Handlers Module

This module defines and registers core action handlers for the SOAR-lite engine.
Each action handler performs a specific incident response task such as logging
comments, running commands, tagging events, or updating case status.

This is a simplified, educational implementation demonstrating how SOAR platforms
execute automated response actions during incident handling.

Action Handler Signature:
    def action_<name>(event: dict, case_dir: Path, params: dict) -> None

Available Actions:
    - add_comment: Append a timestamped comment to case.log
    - run_command: Execute a shell command and capture output
    - tag_event: Add tags to the event
    - set_status: Update case status in case_meta.json
    - log_message: Write a generic log message to case.log
"""

import json
import logging
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

# Configure module logger
logger = logging.getLogger(__name__)

# Type alias for action handler functions
ActionHandler = Callable[[dict, Path, dict], None]

# Registry of action handlers (populated by @register_action decorator)
_ACTION_REGISTRY: dict[str, ActionHandler] = {}


def register_action(name: str) -> Callable[[ActionHandler], ActionHandler]:
    """
    Decorator to register an action handler function.
    
    Args:
        name: The action name used in playbook steps (e.g., "add_comment").
        
    Returns:
        Decorator function that registers the handler.
        
    Example:
        @register_action("add_comment")
        def action_add_comment(event, case_dir, params):
            ...
    """
    def decorator(func: ActionHandler) -> ActionHandler:
        _ACTION_REGISTRY[name] = func
        logger.debug(f"Registered action handler: {name}")
        return func
    return decorator


def get_action_handler(name: str) -> ActionHandler:
    """
    Get an action handler function by name.
    
    Args:
        name: The action name (e.g., "add_comment", "run_command").
        
    Returns:
        The action handler function.
        
    Raises:
        ValueError: If the action name is not registered.
        
    Example:
        handler = get_action_handler("add_comment")
        handler(event, case_dir, {"text": "Investigation started"})
    """
    if name not in _ACTION_REGISTRY:
        available = ", ".join(sorted(_ACTION_REGISTRY.keys()))
        raise ValueError(
            f"Unknown action: '{name}'. Available actions: {available}"
        )
    return _ACTION_REGISTRY[name]


def list_available_actions() -> list[str]:
    """
    Get a list of all registered action names.
    
    Returns:
        Sorted list of available action names.
    """
    return sorted(_ACTION_REGISTRY.keys())


def _get_timestamp() -> str:
    """
    Get the current UTC timestamp in ISO 8601 format.
    
    Returns:
        Timestamp string like "2025-11-29T15:30:45Z".
    """
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _format_template(template: str, event: dict) -> str:
    """
    Format a template string with event fields using Python's str.format().
    
    Supports placeholders like {host}, {ip}, {user}, etc.
    Missing fields are replaced with "<unknown:field>".
    
    Args:
        template: Template string with {field} placeholders.
        event: Event dictionary containing field values.
        
    Returns:
        Formatted string with placeholders replaced.
        
    Example:
        >>> _format_template("Login from {ip} on {host}", {"ip": "1.2.3.4", "host": "srv1"})
        "Login from 1.2.3.4 on srv1"
    """
    # Create a dict that returns "<unknown:key>" for missing keys
    class SafeDict(dict):
        def __missing__(self, key):
            logger.warning(f"Template placeholder '{{{key}}}' not found in event")
            return f"<unknown:{key}>"
    
    safe_event = SafeDict(event)
    
    try:
        return template.format_map(safe_event)
    except Exception as e:
        logger.error(f"Error formatting template '{template}': {e}")
        return template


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
    
    logger.debug(f"Appended to case.log: {message[:50]}...")


# =============================================================================
# ACTION HANDLERS
# =============================================================================

@register_action("add_comment")
def action_add_comment(event: dict, case_dir: Path, params: dict) -> None:
    """
    Append a comment to the case log.
    
    Adds a timestamped comment line to case.log in the case directory.
    Supports Python .format() placeholders with event fields.
    
    Args:
        event: The event dictionary (used for template formatting).
        case_dir: Path to the case directory.
        params: Action parameters:
            - text (str): Comment text, supports {field} placeholders.
            - step_id (str, optional): Step identifier for logging.
            
    Example params:
        {"text": "Suspicious login detected on {host} from {ip}"}
        {"comment": "Suspicious login detected on {host} from {ip}"}
    """
    # Accept both 'text' and 'comment' parameter names
    text = params.get("text") or params.get("comment", "")
    step_id = params.get("step_id", "add_comment")
    
    if not text:
        logger.warning(f"[{step_id}] add_comment called with empty text")
        return
    
    # Format the comment with event fields
    formatted_text = _format_template(text, event)
    
    # Build log message
    message = f"[COMMENT] [{step_id}] {formatted_text}"
    
    _append_to_case_log(case_dir, message)
    logger.info(f"Added comment to case: {formatted_text[:80]}...")


@register_action("run_command")
def action_run_command(event: dict, case_dir: Path, params: dict) -> None:
    """
    Execute a shell command and capture its output.
    
    Runs the specified command using subprocess.run, captures stdout/stderr
    and exit code, and saves them to a log file in the case directory.
    
    Args:
        event: The event dictionary (used for template formatting in cmd).
        case_dir: Path to the case directory.
        params: Action parameters:
            - cmd (str): Shell command to execute, supports {field} placeholders.
            - step_id (str, optional): Step identifier for the output filename.
            - timeout (int, optional): Command timeout in seconds (default: 60).
            
    Example params:
        {"cmd": "nslookup {ip}", "step_id": "dns_lookup", "timeout": 30}
        {"command": "nslookup {ip}"}
        
    Output file: command_<step_id>.log containing stdout, stderr, and exit code.
    """
    # Accept both 'cmd' and 'command' parameter names
    cmd = params.get("cmd") or params.get("command", "")
    step_id = params.get("step_id", "command")
    timeout = params.get("timeout", 60)
    
    if not cmd:
        logger.warning(f"[{step_id}] run_command called with empty cmd")
        return
    
    # Format the command with event fields
    formatted_cmd = _format_template(cmd, event)
    
    logger.info(f"[{step_id}] Executing command: {formatted_cmd}")
    _append_to_case_log(case_dir, f"[COMMAND] [{step_id}] Executing: {formatted_cmd}")
    
    # Execute the command
    try:
        result = subprocess.run(
            formatted_cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=str(case_dir)
        )
        
        stdout = result.stdout or "(no output)"
        stderr = result.stderr or "(no errors)"
        exit_code = result.returncode
        
        logger.info(f"[{step_id}] Command completed with exit code: {exit_code}")
        
    except subprocess.TimeoutExpired:
        stdout = "(command timed out)"
        stderr = f"Command exceeded timeout of {timeout} seconds"
        exit_code = -1
        logger.error(f"[{step_id}] Command timed out after {timeout}s")
        
    except Exception as e:
        stdout = "(command failed)"
        stderr = str(e)
        exit_code = -1
        logger.error(f"[{step_id}] Command execution failed: {e}")
    
    # Save command output to file
    output_file = case_dir / f"command_{step_id}.log"
    timestamp = _get_timestamp()
    
    output_content = f"""Command Execution Log
=====================
Timestamp: {timestamp}
Step ID: {step_id}
Command: {formatted_cmd}
Exit Code: {exit_code}

STDOUT:
-------
{stdout}

STDERR:
-------
{stderr}
"""
    
    output_file.write_text(output_content, encoding="utf-8")
    logger.debug(f"Saved command output to: {output_file}")
    
    # Log result to case.log
    status = "SUCCESS" if exit_code == 0 else "FAILED"
    _append_to_case_log(
        case_dir,
        f"[COMMAND] [{step_id}] {status} (exit code: {exit_code}) - Output saved to {output_file.name}"
    )


@register_action("tag_event")
def action_tag_event(event: dict, case_dir: Path, params: dict) -> None:
    """
    Add tags to the event.
    
    Extends the event's tags list with new tags from params.
    Updates the event.json file in the case directory.
    
    Args:
        event: The event dictionary (will be modified in place).
        case_dir: Path to the case directory.
        params: Action parameters:
            - tags (list[str]): List of tags to add.
            - step_id (str, optional): Step identifier for logging.
            
    Example params:
        {"tags": ["INVESTIGATED", "TIER2_REVIEW"]}
        {"tag": "INVESTIGATED"}
    """
    # Accept both 'tags' (list) and 'tag' (single string) parameter names
    new_tags = params.get("tags") or params.get("tag", [])
    step_id = params.get("step_id", "tag_event")
    
    if not new_tags:
        logger.warning(f"[{step_id}] tag_event called with empty tags list")
        return
    
    if not isinstance(new_tags, list):
        new_tags = [new_tags]
    
    # Get existing tags
    existing_tags = event.get("tags", [])
    if not isinstance(existing_tags, list):
        existing_tags = []
    
    # Add new tags (avoiding duplicates)
    added_tags = []
    for tag in new_tags:
        if tag not in existing_tags:
            existing_tags.append(tag)
            added_tags.append(tag)
    
    # Update event in place
    event["tags"] = existing_tags
    
    # Update event.json in case directory
    event_file = case_dir / "event.json"
    event_file.write_text(json.dumps(event, indent=2), encoding="utf-8")
    
    logger.info(f"[{step_id}] Added tags: {added_tags}")
    _append_to_case_log(
        case_dir,
        f"[TAG] [{step_id}] Added tags: {added_tags}. All tags: {existing_tags}"
    )


@register_action("set_status")
def action_set_status(event: dict, case_dir: Path, params: dict) -> None:
    """
    Update the case status in case_meta.json.
    
    Creates or updates case_meta.json with the specified status.
    Common statuses: OPEN, INVESTIGATING, ESCALATE_TIER2, ESCALATE_TIER3, CLOSED.
    
    Args:
        event: The event dictionary.
        case_dir: Path to the case directory.
        params: Action parameters:
            - status (str): New case status.
            - step_id (str, optional): Step identifier for logging.
            
    Example params:
        {"status": "ESCALATE_TIER2"}
    """
    new_status = params.get("status", "UNKNOWN")
    step_id = params.get("step_id", "set_status")
    
    meta_file = case_dir / "case_meta.json"
    timestamp = _get_timestamp()
    
    # Load existing metadata or create new
    if meta_file.exists():
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
            old_status = meta.get("status", "UNKNOWN")
        except json.JSONDecodeError:
            logger.warning(f"[{step_id}] Invalid case_meta.json, creating new")
            meta = {}
            old_status = "UNKNOWN"
    else:
        meta = {
            "case_id": case_dir.name,
            "event_id": event.get("id", "unknown"),
            "created_at": timestamp,
        }
        old_status = "NEW"
    
    # Update status
    meta["status"] = new_status
    meta["updated_at"] = timestamp
    
    # Track status history
    if "status_history" not in meta:
        meta["status_history"] = []
    
    meta["status_history"].append({
        "from": old_status,
        "to": new_status,
        "timestamp": timestamp,
        "step_id": step_id
    })
    
    # Save updated metadata
    meta_file.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    
    logger.info(f"[{step_id}] Status changed: {old_status} -> {new_status}")
    _append_to_case_log(
        case_dir,
        f"[STATUS] [{step_id}] Status changed: {old_status} -> {new_status}"
    )


@register_action("log_message")
def action_log_message(event: dict, case_dir: Path, params: dict) -> None:
    """
    Write a generic log message to case.log.
    
    Similar to add_comment but with a different log prefix.
    Useful for general-purpose logging during playbook execution.
    
    Args:
        event: The event dictionary (used for template formatting).
        case_dir: Path to the case directory.
        params: Action parameters:
            - text (str): Log message, supports {field} placeholders.
            - level (str, optional): Log level (INFO, WARNING, ERROR). Default: INFO.
            - step_id (str, optional): Step identifier for logging.
            
    Example params:
        {"text": "Starting investigation for {event_type} event", "level": "INFO"}
        {"message": "Starting investigation for {event_type} event"}
    """
    # Accept both 'text' and 'message' parameter names
    text = params.get("text") or params.get("message", "")
    level = params.get("level", "INFO").upper()
    step_id = params.get("step_id", "log_message")
    
    if not text:
        logger.warning(f"[{step_id}] log_message called with empty text")
        return
    
    # Format the message with event fields
    formatted_text = _format_template(text, event)
    
    # Build log message
    message = f"[{level}] [{step_id}] {formatted_text}"
    
    _append_to_case_log(case_dir, message)
    logger.info(f"Logged message: {formatted_text[:80]}...")


# =============================================================================
# MODULE INITIALIZATION
# =============================================================================

# Log available actions when module is loaded
logger.debug(f"Actions module loaded. Available actions: {list_available_actions()}")
