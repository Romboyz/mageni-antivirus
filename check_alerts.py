from mageni_core.management.database import Database


def main():
    db = Database()
    alerts = db.get_alerts(limit=20)
    print(f'Total alertes : {len(alerts)}')
    print()
    for a in alerts:
        print(f"[{a['severity']}] {a['alert_type']} - {a['description']}")


if __name__ == '__main__':
    main()