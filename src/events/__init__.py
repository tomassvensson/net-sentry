"""Configurable alerts about notable events.

* :mod:`src.events.catalogue` lists the alerts with their options; the Alerts page and its API are built from it.
* :mod:`src.events.store` keeps settings and what each alert has learned.
* :mod:`src.events.engine` runs the enabled alerts after each scan cycle, each on its own.
* ``ports``, ``lan``, ``wifi``, ``nearby`` and ``health`` hold the detectors.
"""
