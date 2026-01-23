use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use axum::{
    routing::{delete, get, post, put},
    Router,
};
use tower_http::{
    cors::{Any, CorsLayer},
    services::ServeDir,
    trace::TraceLayer,
};
use tracing::info;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

mod auth;
mod handlers;
mod state;
mod websocket;

use state::AppState;

#[tokio::main]
async fn main() -> Result<()> {
    // Initialize logging
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "komunikator_server=debug,tower_http=debug".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    // Configuration
    let host = std::env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
    let port: u16 = std::env::var("PORT")
        .unwrap_or_else(|_| "3000".to_string())
        .parse()
        .expect("PORT must be a number");
    let db_path = std::env::var("DATABASE_PATH").unwrap_or_else(|_| "data/komunikator.db".to_string());
    let upload_dir = std::env::var("UPLOAD_DIR").unwrap_or_else(|_| "data/uploads".to_string());
    let jwt_secret = std::env::var("JWT_SECRET").unwrap_or_else(|_| "change-me-in-production".to_string());

    // Create data directories
    tokio::fs::create_dir_all("data").await?;
    tokio::fs::create_dir_all(&upload_dir).await?;

    // Initialize application state
    let state = Arc::new(AppState::new(&db_path, &upload_dir, &jwt_secret)?);

    // Start P2P and discovery services
    state.start_services().await?;

    // Build router
    let app = Router::new()
        // Auth routes
        .route("/api/auth/register", post(handlers::auth::register))
        .route("/api/auth/login", post(handlers::auth::login))
        .route("/api/auth/logout", post(handlers::auth::logout))
        .route("/api/auth/me", get(handlers::auth::me))
        // User routes
        .route("/api/users", get(handlers::users::list_users))
        .route("/api/users/{id}", get(handlers::users::get_user))
        .route("/api/users/profile", post(handlers::users::update_profile))
        .route("/api/users/search", get(handlers::contacts::search_user))
        // Contact routes
        .route("/api/contacts", get(handlers::contacts::list_contacts))
        .route("/api/contacts/add", post(handlers::contacts::add_contact))
        .route("/api/contacts/pending", get(handlers::contacts::list_pending))
        .route("/api/contacts/accept/{id}", post(handlers::contacts::accept_contact))
        .route("/api/contacts/block/{id}", post(handlers::contacts::block_contact))
        .route("/api/contacts/{id}", delete(handlers::contacts::remove_contact))
        // Room routes
        .route("/api/rooms", get(handlers::rooms::list_rooms))
        .route("/api/rooms", post(handlers::rooms::create_room))
        .route("/api/rooms/group", post(handlers::rooms::create_group))
        .route("/api/rooms/{id}", get(handlers::rooms::get_room))
        .route("/api/rooms/{id}", put(handlers::rooms::update_room))
        .route("/api/rooms/{id}/messages", get(handlers::rooms::get_messages))
        .route("/api/rooms/{id}/members", get(handlers::rooms::get_members_list))
        .route("/api/rooms/{id}/members", post(handlers::rooms::add_members))
        .route("/api/rooms/{id}/members/{user_id}", delete(handlers::rooms::remove_member))
        .route("/api/rooms/{id}/leave", delete(handlers::rooms::leave_room))
        .route("/api/rooms/dm/{user_id}", post(handlers::rooms::get_or_create_dm))
        // File routes
        .route("/api/files/upload", post(handlers::files::upload_file))
        .route("/api/files/{id}", get(handlers::files::download_file))
        .route("/api/files/{id}/thumbnail", get(handlers::files::get_thumbnail))
        // Voice routes
        .route("/api/voice/upload", post(handlers::files::upload_voice))
        .route("/api/voice/{message_id}", get(handlers::files::get_voice_audio))
        // Settings routes
        .route("/api/settings", get(handlers::settings::get_settings))
        .route("/api/settings", put(handlers::settings::update_settings))
        .route("/api/settings/encryption", get(handlers::settings::get_all_room_encryption))
        .route("/api/rooms/{id}/encryption", get(handlers::settings::get_room_encryption))
        .route("/api/rooms/{id}/encryption", put(handlers::settings::update_room_encryption))
        // WebSocket
        .route("/ws", get(websocket::ws_handler))
        // Static files (uploads)
        .nest_service("/uploads", ServeDir::new(&upload_dir))
        // Middleware
        .layer(TraceLayer::new_for_http())
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any),
        )
        .with_state(state);

    // Start server
    let addr: SocketAddr = format!("{}:{}", host, port).parse()?;
    info!("Server listening on http://{}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}
