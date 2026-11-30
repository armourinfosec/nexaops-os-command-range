"""NexaOps worker agent.

Each NexaOps worker container runs one copy of this service with a single
operational module (``LAB_MODULE``). The module contains the code path that the
business application calls (for example network diagnostics or report
generation) in two versions: the deliberately vulnerable one used by the
training range and a hardened reference implementation.

INTENTIONALLY VULNERABLE TRAINING SOFTWARE - run only inside the isolated
NexaOps lab containers.
"""

__version__ = "1.0.0"
