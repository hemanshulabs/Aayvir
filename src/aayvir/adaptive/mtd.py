"""In-memory demo alias rotation; stable identity must never leave trusted services."""

from uuid import uuid4


class AliasMapper:
    def __init__(self, stable_identity: str) -> None:
        self.__stable_identity = stable_identity
        self.current_alias = f"ext-{uuid4().hex[:8]}"

    def rotate(self) -> tuple[str, str]:
        old = self.current_alias
        self.current_alias = f"ext-{uuid4().hex[:8]}"
        return old, self.current_alias

    def resolve_for_trusted_service(self, alias: str) -> str:
        if alias != self.current_alias:
            raise LookupError("Alias is retired or unknown")
        return self.__stable_identity
