# Домашнее задание № 12. Анализ сетевого дампа

Я разобрал учебный сетевой дамп с помощью Python и PyShark. Для примера использовал `data/training_traffic.pcap` — синтетическую запись из 19 пакетов с тестовыми IP-адресами и доменами `.example`.

## Запуск

Нужны Python 3 и TShark. TShark входит в [пакет Wireshark](https://www.wireshark.org/download.html). Команды выполняются из корня репозитория.

```bash
python -m pip install -r requirements.txt
python analyze_pcap.py data/training_traffic.pcap
```

Если `tshark` недоступен через `PATH`, можно передать путь явно.

```powershell
python analyze_pcap.py data/training_traffic.pcap --tshark "C:\Program Files\Wireshark\tshark.exe"
```

## Результаты

- [`dns_queries.csv`](results/dns_queries.csv) — время в UTC, клиент, DNS-сервер, домен, тип запроса и код ответа. Пустой код означает, что для запроса не найден связанный ответ в дампе.
- [`ip_addresses.csv`](results/ip_addresses.csv) — адреса и количество пакетов, где каждый адрес встречается как отправитель или получатель.
- [`conversations.csv`](results/conversations.csv) — протокол, адреса и порты обеих сторон, число пакетов в обоих направлениях.

![Количество DNS-запросов по минутам](results/dns_by_minute.png)

Клиент `192.0.2.10` отправил восемь DNS-запросов на `192.0.2.53`. Пять завершились успешно, а три запроса к `telemetry.example` получили `NXDOMAIN`. Все три произошли в 09:01 UTC, когда число запросов выросло с двух до четырёх. В реальной записи такую серию стоило бы сопоставить с настройками приложения и журналом DNS-сервера. В учебном дампе она смоделирована заранее.

В дампе также видно установление TCP-соединения с `198.51.100.20:443` по пакетам SYN, SYN/ACK и ACK.
