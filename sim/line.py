"""The shared line. Same nodes and numbers as Team B's test.py, so node ids in their alerts match ours."""
import contextlib
import io
import random

import simpy
from factorysimpy.edges.buffer import Buffer
from factorysimpy.nodes.machine import Machine
from factorysimpy.nodes.sink import Sink
from factorysimpy.nodes.source import Source


def quiet():
    """FactorySimPy prints a line for every event. Wrap building and running in this to keep output readable."""
    return contextlib.redirect_stdout(io.StringIO())


def build(seed=0, topology="single", env=None):
    """Build a FactorySimPy line.
    - topology="single": Team B's exact 1-machine line (SRC -> BUF1 -> MACHINE1 -> BUF2 -> SINK).
    - topology="parallel": dual-branch line (SRC -> BUF1A/B -> MACHINE1/2 -> BUF2A/B -> SINK) so
      Tier 2 isolation demonstrates genuine partial production loss while the healthy branch keeps running.
    - env: optional SimPy Environment (e.g. simpy.rt.RealtimeEnvironment for live HTTP demos).
    """
    # RANDOM edge selection draws from the global random module, so the seed makes replays repeat exactly.
    random.seed(seed)
    env = env if env is not None else simpy.Environment()
    with quiet():
        if topology == "single":
            nodes = {
                "SRC": Source(env, id="SRC", flow_item_type="item", inter_arrival_time=0.8,
                              blocking=False, out_edge_selection="RANDOM"),
                "MACHINE1": Machine(env, id="MACHINE1", work_capacity=4, processing_delay=1.1, blocking=False,
                                    in_edge_selection="RANDOM", out_edge_selection="RANDOM"),
                "SINK": Sink(env, id="SINK"),
                "BUF1": Buffer(env, id="BUF1", capacity=4, delay=0.5, mode="FIFO"),
                "BUF2": Buffer(env, id="BUF2", capacity=4, delay=0.5, mode="FIFO"),
            }
            nodes["BUF1"].connect(nodes["SRC"], nodes["MACHINE1"])
            nodes["BUF2"].connect(nodes["MACHINE1"], nodes["SINK"])
        elif topology == "parallel":
            nodes = {
                "SRC": Source(env, id="SRC", flow_item_type="item", inter_arrival_time=0.5,
                              blocking=False, out_edge_selection="ROUND_ROBIN"),
                "MACHINE1": Machine(env, id="MACHINE1", work_capacity=2, processing_delay=1.1, blocking=False),
                "MACHINE2": Machine(env, id="MACHINE2", work_capacity=2, processing_delay=1.1, blocking=False),
                "SINK": Sink(env, id="SINK"),
                "BUF1A": Buffer(env, id="BUF1A", capacity=4, delay=0.5, mode="FIFO"),
                "BUF1B": Buffer(env, id="BUF1B", capacity=4, delay=0.5, mode="FIFO"),
                "BUF2A": Buffer(env, id="BUF2A", capacity=4, delay=0.5, mode="FIFO"),
                "BUF2B": Buffer(env, id="BUF2B", capacity=4, delay=0.5, mode="FIFO"),
            }
            nodes["BUF1A"].connect(nodes["SRC"], nodes["MACHINE1"])
            nodes["BUF1B"].connect(nodes["SRC"], nodes["MACHINE2"])
            nodes["BUF2A"].connect(nodes["MACHINE1"], nodes["SINK"])
            nodes["BUF2B"].connect(nodes["MACHINE2"], nodes["SINK"])
        else:
            raise ValueError(f"unknown topology: {topology!r}")
    return env, nodes
