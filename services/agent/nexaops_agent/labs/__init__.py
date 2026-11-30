"""Operational modules - one per NexaOps worker (selected with LAB_MODULE).

Module contract:
    LAB_ID                     lab identifier (matches labs/<id>/lab-manifest.yaml)
    OPERATIONS                 {"operation.name": ("vulnerable_fn", "secure_fn")}
    seed(ws) -> dict           create the workspace contents; return per-reset secrets
    evaluate(record, ev)       return an evidence summary once the completion condition holds
"""
