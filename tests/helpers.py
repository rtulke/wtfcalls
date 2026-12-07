from wtfcalls.connection import EnhancedConnection


def make_conn(pid=100, name="curl", lip="192.168.1.10", lp=50000,
              rip="93.184.216.34", rp=443, direction="out", proto="tcp"):
    return EnhancedConnection(pid=pid, lip=lip, lp=lp, rip=rip, rp=rp,
                              process_name=name, direction=direction, proto=proto)


class FakeCollector:
    """Returns fresh connection objects for the configured specs on every poll"""
    def __init__(self, specs=()):
        self.specs = list(specs)
        self.error = None
        self.last_listening = []

    def get_connections(self):
        if self.error:
            raise self.error
        conns = [make_conn(**spec) for spec in self.specs]
        return {c.key: c for c in conns}


class FakeTraffic:
    available = True

    def __init__(self):
        self.counters = {}  # (lip, lp, rip, rp) -> (sent, received)

    def update(self, connections):
        for conn in connections.values():
            counters = self.counters.get((conn.lip, conn.lp, conn.rip, conn.rp))
            if counters:
                conn.update_traffic(*counters)

    def reset(self):
        pass


class FakeResolver:
    def __init__(self, names=None):
        self.names = names or {}
        self.cache = {}
        self.closed = False

    def resolve(self, ip):
        return self.names.get(ip, ip)

    def clear(self):
        self.cache.clear()

    def shutdown(self):
        self.closed = True
