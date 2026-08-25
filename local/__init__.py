"""Local (this-machine) tier of the banga two-tier queue (E-8).

Server (SAM stack) = persistence only. This package is the persisted local processing +
prioritization layer an operator-side consumer drives: a durable append-only queue synced from
the server journal, plus pure per-(source, kind) coalescing before the board is presented.
"""
