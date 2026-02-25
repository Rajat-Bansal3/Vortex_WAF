pub async fn get_redis_client(redis_con: &str) -> Result<redis::Client, redis::RedisError> {
    let client = redis::Client::open(redis_con)?;
    Ok(client)
}
pub async fn connect_to_redis_multiplex(
    redis_con: &str,
) -> Result<redis::aio::MultiplexedConnection, redis::RedisError> {
    let client = redis::Client::open(redis_con)?;
    let conn = client.get_multiplexed_async_connection().await?;
    Ok(conn)
}
