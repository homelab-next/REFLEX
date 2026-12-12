"""Joining an inbound actor's episode to the episode of the instance it reached (risk-design 3.4, 1.6): one incident, each episode naming the other. Pure: it reads
the stored observations of the instance (`reached_by_exploit`, whose evidence names the inbound entity) and the open episodes, and says which pairs to join.

Rules, so that unrelated actors are never merged:
  * the inbound entity must have its OWN open episode (an address with no episode of its own, a harmless client, is never linked);
  * the reach must come shortly BEFORE the instance's own behaviour (its first scoring observation other than the reach itself): from 10 minutes after it (a 10-minute flow record dates the behaviour at the start of its interval) back to
    15 minutes before it. A reach from an hour ago, or after the behaviour, is not the cause;
  * an instance episode joins ONE inbound episode: the one whose reach was nearest before the behaviour; any other actor that also reached it keeps its own
    episode, unlinked (their number is in the README's resolved list as a deliberate choice, never a merge);
  * once an instance episode is linked it stays with that inbound episode; a later actor does not take it over.
Works in either order of arrival: it is evaluated over every open episode on every run, so an instance episode that arrives first or late is joined when the
inbound one appears (and the reverse)."""
import hashlib

from . import riskdata
from .riskscore import epoch

OWN_POINTS = 15                                   # what a cluster member must have earned itself before its reach can join its cluster to an instance (the "pays its own way" figure of the receipt)
BEFORE_SECONDS, AFTER_SECONDS = 900, 600          # 600 after: a 10-minute flow record dates the behaviour at its interval's start, up to that much before the reach


def incident_id(inbound_episode_id, instance_entity):
    return "inc-" + hashlib.sha256(f"{inbound_episode_id}|{instance_entity}".encode()).hexdigest()[:16]


def pairs(store, eps, member_of):
    """[(inbound entity, instance entity, incident id)] for the open episodes `eps` ({entity: episode}). `member_of`: address entity -> its cluster entity."""
    out = []
    for inst, iep in sorted(eps.items()):
        if not inst.startswith("inst:") or iep is None or iep.get("state") == "closed":
            continue
        obs = [o for o in store.observations(inst) if o["rule"] in riskdata.RULES]
        reach = [o for o in obs if o["rule"] == "reached_by_exploit"]
        own = [o for o in obs if o["rule"] != "reached_by_exploit" and o["points"] > 0]
        if not reach or not own:
            continue
        t0 = min(epoch(o["last"]) for o in own)          # the earliest time any of its own behaviour was seen (a daily or hourly rule is dated by its interval, so its start says nothing)
        best = None
        for o in reach:
            ev = o["evidence"]
            ent = ev[5:] if ev.startswith("from ") else None
            if not ent:
                continue
            who = ent
            ent = member_of.get(ent) or (store.get_state(ent) or {}).get("cluster") or ent
            if ent != who and sum(x["points"] for x in store.observations(who)) < OWN_POINTS:
                continue                                # a member that has nothing of its own is a bystander the cluster only borders: it never carries the cluster's episode to an instance
            inb = eps.get(ent)
            if inb is None or inb.get("state") == "closed":
                continue
            gap = t0 - epoch(o["last"])
            if not -AFTER_SECONDS <= gap <= BEFORE_SECONDS:
                continue
            if iep.get("linked") and inb["id"] not in iep["linked"]:
                continue                                # already joined to another: stays with it
            if best is None or epoch(o["last"]) > best[0]:
                best = (epoch(o["last"]), ent, inb)
        if best:
            out.append((best[1], inst, incident_id(best[2]["id"], inst)))
    return out
