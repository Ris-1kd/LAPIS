"""Shared background for rule identification in the generated Python experiment."""
import hashlib
import json

VERSION = "1"
CARDS = (
    ("cwe-context", "CWE-20 and CWE-22",
     "Input validation and path restrictions concern the meaning and use of a value. "
     "Identify where data enters the stated trust boundary and which operation consumes it. "
     "A parameter name alone cannot establish external control. An ordinary output callback "
     "can be an observation point in a flow experiment without being a security-sensitive API."),
    ("framework-entry", "Python callback registration and web request binding",
     "Distinguish a function registered as a handler from a callable supplied to that handler. "
     "A route decorator or registration can identify an entry. Determine which arguments are "
     "bound to request data and which are dependencies. In a plain function example, use "
     "the snippet's own calling convention. Do not infer a web route without registration evidence."),
    ("yasa-endpoints", "LAPIS Python benchmark rule schema",
     "YASA entrypoints locate a function by filePath and functionName. TaintSource may "
     "scope a source by scopeFile and scopeFunc. FuncCallTaintSink describes a call and "
     "selects the observed argument. A return value, receiver, and argument are different "
     "locations. Use these distinctions when choosing identifiers for the experiment schema."),
)


def bundle():
    """Build the same context for every example from package-owned constants."""
    cards = [dict(id=key, source=source, text=text) for key, source, text in CARDS]
    data = dict(version=VERSION, cards=cards)
    encoded = json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return dict(**data, sha256=hashlib.sha256(encoded).hexdigest())
