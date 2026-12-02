#!/usr/bin/env python3
"""Minimal renderer for this repo's overlays (subset of kustomize used here:
resources, namespace, nameSuffix, images[].digest, JSON6902 patches).
Real deployments can use `kubectl kustomize`; this exists so CI can validate
without extra binaries.   usage: render.py k8s/dc1 > out.yaml"""
import os
import sys

import jsonpatch
import yaml


def load(path):
    with open(path, encoding="utf-8") as f:
        return [d for d in yaml.safe_load_all(f) if d]


def build(d):
    k = load(os.path.join(d, "kustomization.yaml"))[0]
    objs = []
    for r in k.get("resources", []):
        p = os.path.join(d, r)
        objs += build(p) if os.path.isdir(p) else load(p)
    for o in objs:
        if k.get("namespace") and o["kind"] != "Namespace":
            o["metadata"]["namespace"] = k["namespace"]
        if k.get("nameSuffix") and o["kind"] not in ("Namespace",):
            o["metadata"]["name"] += k["nameSuffix"]
    for p in k.get("patches", []):
        ops = yaml.safe_load(p["patch"])
        for o in objs:
            if o["kind"] == p["target"]["kind"]:
                new = jsonpatch.apply_patch(o, ops)
                o.clear(); o.update(new)
    for img in k.get("images", []):
        ref = f"{img['newName']}@{img['digest']}"
        for o in objs:
            spec = o.get("spec", {}).get("template", {}).get("spec", {})
            for c in spec.get("containers", []) + spec.get("initContainers", []):
                if c["image"] == img["name"]:
                    c["image"] = ref
    return objs


if __name__ == "__main__":
    yaml.safe_dump_all(build(sys.argv[1]), sys.stdout, sort_keys=False, explicit_start=True)
