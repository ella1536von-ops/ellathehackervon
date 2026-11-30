"""PromptSentinel: a standalone prompt-injection detection harness.

The command-line shape follows Ella's Pulse: rule-based detections that
surface artifacts with evidence, and a JSON-lines log of what the agent
did. PromptSentinel does not import that tool. Its sandbox never touches
the host.
"""

__version__ = "1.0.0"
