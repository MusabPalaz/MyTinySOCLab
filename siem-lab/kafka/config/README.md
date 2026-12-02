# kafka/config/

Bu dizin **bilerek boştur.**

`apache/kafka:3.9.0` imajı, `server.properties` dosyasını her açılışta
`KAFKA_*` ortam değişkenlerinden **kendisi üretir**. Bu yüzden Kafka'nın tüm
yapılandırması [`../../docker-compose.yml`](../../docker-compose.yml) içindeki
`kafka` servisinin `environment` bloğunda tutulur — tek kaynak, tek yer.

Dosya bazlı ayar gerekirse (örneğin ileride SASL/ACL eklenirse) buraya
`server.properties` veya `jaas.conf` konur ve compose'a şu şekilde bağlanır:

```yaml
volumes:
  - ./kafka/config/server.properties:/opt/kafka/config/server.properties:ro
```

> ⚠️ Ortam değişkeni ile dosyayı **aynı anda** kullanmayın; imajın giriş
> script'i dosyanın üzerine yazar ve hangi ayarın geçerli olduğu belirsizleşir.

## Mevcut Kafka yapılandırmasının özeti

| Ayar | Değer | Neden |
|---|---|---|
| Mod | KRaft (`broker,controller`) | ZooKeeper yok, tek process |
| `node.id` | `1` | Tek düğüm |
| INTERNAL listener | `siem-kafka:29092` | Docker iç ağı — Logstash bunu kullanır |
| EXTERNAL listener | `${SIEM_HOST}:9092` | LAN'daki Fluent Bit ajanları |
| CONTROLLER listener | `siem-kafka:9093` | `0.0.0.0` **olamaz** — bkz. README §16.1 |
| Topic | `security-events` | 3 partition / RF=1 |
| Retention | 7 gün (`604800000` ms) | Lab için yeterli tampon |
| Auto topic create | `false` | Yanlış yazılan topic sessizce oluşmasın |
