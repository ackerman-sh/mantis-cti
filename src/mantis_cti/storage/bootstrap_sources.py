from mantis_cti.storage.postgres import PostgresStore
from mantis_cti.trusted_sources import TRUSTED_STARTER_SOURCES


def main() -> None:
    store = PostgresStore()
    store.initialize()
    result = store.reconcile_trusted_sources(TRUSTED_STARTER_SOURCES)
    print(
        "Reconciled trusted starter sources: "
        f"{result['upserted']} active, {result['disabled_outdated']} outdated disabled."
    )


if __name__ == "__main__":
    main()
