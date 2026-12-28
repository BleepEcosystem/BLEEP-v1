// Must be rejected: a mutating route with no authorization filter.
fn transfer_route(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "transfer")
        .and(warp::post())
        .and(limited_json_body::<TransferReq>())
        .and_then(|req: TransferReq| async move { Ok::<_, warp::Rejection>(warp::reply::json(&req)) })
}
