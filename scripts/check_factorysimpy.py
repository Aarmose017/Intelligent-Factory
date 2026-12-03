"""Show what FactorySimPy lets us read and change, live.

Runs the checks behind docs/environment-notes.md on a small line:
Source -> Buffer -> Machine -> Buffer -> Sink, items every 2 ticks, 3 ticks to process.

    python scripts/check_factorysimpy.py
"""
import contextlib
import io

import simpy
from factorysimpy.edges.buffer import Buffer
from factorysimpy.nodes.machine import Machine
from factorysimpy.nodes.sink import Sink
from factorysimpy.nodes.source import Source


def build():
    env = simpy.Environment()
    src = Source(env, id="src", inter_arrival_time=2)
    m = Machine(env, id="m1", processing_delay=3)
    snk = Sink(env, id="sink")
    b1 = Buffer(env, id="b1", capacity=5)
    b2 = Buffer(env, id="b2", capacity=5)
    # connect() prints too, keep it quiet like run()
    with contextlib.redirect_stdout(io.StringIO()):
        b1.connect(src, m)
        b2.connect(m, snk)
    return env, src, m, snk, b1


def run(env, until):
    # The library prints a line for every event. Hide it so the results are readable.
    with contextlib.redirect_stdout(io.StringIO()):
        env.run(until=until)


def at(env, t, change):
    def proc(env):
        yield env.timeout(t)
        change()
    env.process(proc(env))


print("1. What we can read, after 40 ticks")
env, src, m, snk, b1 = build()
run(env, 40)
print("   machine state       ", m.state)
print("   items processed     ", m.stats["num_item_processed"])
print("   time in each state  ", m.stats["total_time_spent_in_states"])
print("   source generated    ", src.stats["num_item_generated"])
print("   sink received       ", snk.stats["num_item_received"])

print("\n2. We can change it mid run: processing_delay 3 -> 12 at tick 20")
env, src, m, snk, b1 = build()
at(env, 20, lambda: setattr(m, "processing_delay", 12))
run(env, 80)
print("   delay used per item ", m.stats["processing_delay"])

print("\n3. Trap: setting buffer capacity does not change the real limit")
env, src, m, snk, b1 = build()
b1.capacity = 99
print("   b1.capacity         ", b1.capacity)
print("   real store capacity ", b1.inbuiltstore.capacity)

print("\n4. Trap: setting machine.state only changes what is reported")
env, src, m, snk, b1 = build()
at(env, 10, lambda: setattr(m, "state", "BLOCKED_STATE"))
run(env, 40)
print("   items processed     ", m.stats["num_item_processed"], "(12 with no change, so the machine kept working)")

print("\n5. Safe state candidate: stop the Source at tick 20, let the line drain")
env, src, m, snk, b1 = build()
at(env, 20, lambda: setattr(src, "inter_arrival_time", 1e9))
run(env, 80)
print("   source generated    ", src.stats["num_item_generated"])
print("   sink received       ", snk.stats["num_item_received"], "(all of them, line drained)")
print("   machine state       ", m.state)

print("\n6. Open problem: stopping is one way")
env, src, m, snk, b1 = build()
at(env, 20, lambda: setattr(m, "processing_delay", 1e9))
at(env, 30, lambda: setattr(m, "processing_delay", 3))
run(env, 80)
baseline = build()
run(baseline[0], 80)
print("   sink by tick 80, stopped then restored", snk.stats["num_item_received"])
print("   sink by tick 80, never stopped        ", baseline[3].stats["num_item_received"])
print("   so return to normal needs another way to restart a node")
