"""Startup-built domain indexes; lookups never iterate the suffix list."""
from __future__ import annotations

from collections import deque


class DomainSuffixIndex:
    """Reverse-label trie retaining declaration order for diagnostic reasons."""
    __slots__ = ("root",)

    def __init__(self, suffixes: tuple[str, ...]):
        self.root = {}
        for rank, suffix in enumerate(suffixes):
            node = self.root
            for label in reversed(suffix.split(".")):
                node = node.setdefault(label, {})
            node.setdefault("", (rank, suffix))

    def match(self, host: str) -> str | None:
        node = self.root
        best = None
        for label in reversed(host.split(".")):
            node = node.get(label)
            if node is None:
                break
            found = node.get("")
            if found is not None and (best is None or found[0] < best[0]):
                best = found
        return best[1] if best is not None else None


class KeywordIndex:
    """Aho–Corasick automaton; first declared matching keyword wins."""
    __slots__ = ("keywords", "edges", "failure", "output")

    def __init__(self, keywords: tuple[str, ...]):
        self.keywords = keywords
        self.edges: list[dict[str, int]] = [{}]
        self.failure = [0]
        self.output: list[int | None] = [None]
        for rank, keyword in enumerate(keywords):
            state = 0
            for char in keyword:
                following = self.edges[state].get(char)
                if following is None:
                    following = len(self.edges)
                    self.edges[state][char] = following
                    self.edges.append({})
                    self.failure.append(0)
                    self.output.append(None)
                state = following
            if self.output[state] is None:
                self.output[state] = rank
        queue = deque(self.edges[0].values())
        while queue:
            state = queue.popleft()
            for char, following in self.edges[state].items():
                queue.append(following)
                fallback = self.failure[state]
                while fallback and char not in self.edges[fallback]:
                    fallback = self.failure[fallback]
                self.failure[following] = self.edges[fallback].get(char, 0)
                inherited = self.output[self.failure[following]]
                own = self.output[following]
                if inherited is not None and (own is None or inherited < own):
                    self.output[following] = inherited

    def match(self, host: str) -> str | None:
        state = 0
        best = None
        for char in host:
            while state and char not in self.edges[state]:
                state = self.failure[state]
            state = self.edges[state].get(char, 0)
            found = self.output[state]
            if found is not None and (best is None or found < best):
                best = found
                if best == 0:
                    break
        return self.keywords[best] if best is not None else None
