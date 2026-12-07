// The official Apache Kafka Java client (kafka-clients 3.9.1) against NetGet's broker. Run as
// a single-file source program:
//   java -cp kafka-clients-3.9.1.jar:slf4j-api-1.7.36.jar JavaPeer.java <bootstrap> <topic>
//     produce one record and wait for its offset, then assign partition 0, seek to 0 and poll
//     until a record arrives. Idempotence is off (InitProducerId is not implemented) and there
//     is no group.id, so the consumer needs no coordinator.
//   java ... JavaPeer.java <bootstrap> <topic> group <group.id>
//     a consumer-group member: subscribe (FindCoordinator, JoinGroup, SyncGroup, OffsetFetch,
//     ListOffsets when nothing is committed), poll one record, commitSync the next offset,
//     read the commit back with committed() (OffsetFetch), then close (LeaveGroup).
//   java ... JavaPeer.java <bootstrap> <topic> linger <group.id>
//     a consumer-group member with a 6 s session timeout and a 1 s heartbeat interval that
//     commits nothing: it prints JOINED once it has its assignment and then polls until it is
//     killed. Only its Heartbeats keep it in the group.
//   java ... JavaPeer.java <bootstrap> <topic> produce <compression.type> <acks> <value>
//     produce one record with that compression and acks setting. Needs snappy-java, lz4-java
//     and zstd-jni on the class path for those codecs (they ship in Kafka's libs/).
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.clients.producer.RecordMetadata;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;

public class JavaPeer {
    public static void main(String[] args) throws Exception {
        String bootstrap = args[0];
        String topic = args[1];
        if (args.length > 3 && args[2].equals("group")) {
            group(bootstrap, topic, args[3]);
            return;
        }
        if (args.length > 3 && args[2].equals("linger")) {
            linger(bootstrap, topic, args[3]);
            return;
        }
        if (args.length > 5 && args[2].equals("produce")) {
            produce(bootstrap, topic, args[3], args[4], args[5]);
            return;
        }
        Properties p = new Properties();
        p.put("bootstrap.servers", bootstrap);
        p.put("acks", "1");
        p.put("enable.idempotence", "false");
        p.put("linger.ms", "0");
        p.put("max.block.ms", "15000");
        p.put("request.timeout.ms", "10000");
        p.put("delivery.timeout.ms", "20000");
        p.put("key.serializer", StringSerializer.class.getName());
        p.put("value.serializer", StringSerializer.class.getName());
        try (KafkaProducer<String, String> producer = new KafkaProducer<>(p)) {
            RecordMetadata m = producer
                    .send(new ProducerRecord<>(topic, 0, "java-key", "hello from the java client"))
                    .get();
            System.out.println("PRODUCED partition=" + m.partition() + " offset=" + m.offset());
        }
        Properties c = new Properties();
        c.put("bootstrap.servers", bootstrap);
        c.put("enable.auto.commit", "false");
        c.put("request.timeout.ms", "10000");
        c.put("key.deserializer", StringDeserializer.class.getName());
        c.put("value.deserializer", StringDeserializer.class.getName());
        try (KafkaConsumer<String, String> consumer = new KafkaConsumer<>(c)) {
            TopicPartition tp = new TopicPartition(topic, 0);
            consumer.assign(List.of(tp));
            consumer.seek(tp, 0);
            long deadline = System.currentTimeMillis() + 20000;
            while (System.currentTimeMillis() < deadline) {
                for (ConsumerRecord<String, String> r : consumer.poll(Duration.ofMillis(500))) {
                    System.out.println("CONSUMED offset=" + r.offset() + " key=" + r.key() + " value=" + r.value());
                    return;
                }
            }
        }
        System.err.println("no record consumed within 20s");
        System.exit(3);
    }

    static void linger(String bootstrap, String topic, String groupId) {
        Properties c = new Properties();
        c.put("bootstrap.servers", bootstrap);
        c.put("group.id", groupId);
        c.put("enable.auto.commit", "false");
        c.put("auto.offset.reset", "earliest");
        c.put("session.timeout.ms", "6000");
        c.put("heartbeat.interval.ms", "1000");
        c.put("request.timeout.ms", "10000");
        c.put("key.deserializer", StringDeserializer.class.getName());
        c.put("value.deserializer", StringDeserializer.class.getName());
        try (KafkaConsumer<String, String> consumer = new KafkaConsumer<>(c)) {
            consumer.subscribe(List.of(topic));
            boolean joined = false;
            while (true) {
                consumer.poll(Duration.ofMillis(500));
                if (!joined && !consumer.assignment().isEmpty()) {
                    joined = true;
                    System.out.println("JOINED " + consumer.assignment());
                    System.out.flush();
                }
            }
        }
    }

    static void produce(String bootstrap, String topic, String compression, String acks, String value)
            throws Exception {
        Properties p = new Properties();
        p.put("bootstrap.servers", bootstrap);
        p.put("acks", acks);
        p.put("compression.type", compression);
        p.put("enable.idempotence", "false");
        p.put("linger.ms", "0");
        p.put("max.block.ms", "15000");
        p.put("request.timeout.ms", "10000");
        p.put("delivery.timeout.ms", "20000");
        p.put("key.serializer", StringSerializer.class.getName());
        p.put("value.serializer", StringSerializer.class.getName());
        try (KafkaProducer<String, String> producer = new KafkaProducer<>(p)) {
            RecordMetadata m = producer.send(new ProducerRecord<>(topic, 0, "java-key", value)).get();
            producer.flush();
            System.out.println("PRODUCED compression=" + compression + " acks=" + acks
                    + " offset=" + (m.hasOffset() ? Long.toString(m.offset()) : "none"));
        }
    }

    static void group(String bootstrap, String topic, String groupId) {
        Properties c = new Properties();
        c.put("bootstrap.servers", bootstrap);
        c.put("group.id", groupId);
        c.put("enable.auto.commit", "false");
        c.put("auto.offset.reset", "earliest");
        c.put("request.timeout.ms", "10000");
        c.put("key.deserializer", StringDeserializer.class.getName());
        c.put("value.deserializer", StringDeserializer.class.getName());
        TopicPartition tp = new TopicPartition(topic, 0);
        try (KafkaConsumer<String, String> consumer = new KafkaConsumer<>(c)) {
            consumer.subscribe(List.of(topic));
            long deadline = System.currentTimeMillis() + 30000;
            while (System.currentTimeMillis() < deadline) {
                for (ConsumerRecord<String, String> r : consumer.poll(Duration.ofMillis(500))) {
                    System.out.println("CONSUMED offset=" + r.offset() + " key=" + r.key() + " value=" + r.value());
                    System.out.println("ASSIGNED " + consumer.assignment());
                    long next = r.offset() + 1;
                    consumer.commitSync(Map.of(tp, new OffsetAndMetadata(next, "java-commit")));
                    System.out.println("COMMITTED offset=" + next);
                    OffsetAndMetadata back = consumer.committed(Set.of(tp)).get(tp);
                    System.out.println("FETCHED_COMMITTED offset=" + (back == null ? "none" : back.offset())
                            + " metadata=" + (back == null ? "" : back.metadata()));
                    return;
                }
            }
        }
        System.err.println("no record consumed within 30s");
        System.exit(3);
    }
}
