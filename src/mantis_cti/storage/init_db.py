from mantis_cti.storage.postgres import PostgresStore


def main() -> None:
    store = PostgresStore()
    store.initialize()
    print("Initialized PostgreSQL schema for MANTIS-CTI.")


if __name__ == "__main__":
    main()
