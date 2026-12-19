from collections.abc import Callable

type StatusSink = Callable[[str], None]
