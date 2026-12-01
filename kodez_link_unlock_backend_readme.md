# Kodez Link Unlock Backend

Backend service and Telegram bot for managing link unlocking, user quotas, and administrative operations.

## Project Structure

```text
kodez-link-unlock/
└── backend/
    ├── app/
    │   ├── api/              # REST API endpoints and dependencies
    │   ├── bot/              # Telegram bot initialization and command handlers
    │   ├── services/         # Core business logic (admin, link, quota, user services)
    │   ├── config.py         # Application configuration and environment settings
    │   ├── database.py       # Database connection and session management
    │   ├── logging_config.py # Centralized logging setup
    │   ├── models.py         # Database models
    │   └── security.py       # Authentication and security utilities
    ├── .env.example          # Sample environment variables
    └── requirements.txt      # Python dependencies
```

## Prerequisites

- Python 3.10+
- `pip` (Python package manager)
- Virtual environment tool (`venv`)

## Setup & Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/<your-username>/kodez-link-unlock-backend.git
   cd kodez-link-unlock-backend/backend
   ```

2. **Create and activate a virtual environment:**
   - **Windows:**
     ```bash
     python -m venv venv
     venv\Scripts\activate
     ```
   - **macOS / Linux:**
     ```bash
     python3 -m venv venv
     source venv/bin/activate
     ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment variables:**
   Copy `.env.example` to `.env` and fill in your credentials (database URL, bot token, secret keys, etc.):
   ```bash
   cp .env.example .env
   ```

## Running the Application

Run the API server and the bot from the `backend/` directory:

- **Start the API server:**
  ```bash
  uvicorn app.api.main:app --reload
  ```
  *(Update the command above if your API uses a different ASGI/WSGI runner.)*

- **Start the Bot:**
  ```bash
  python -m app.bot.main
  ```

## License

This project is proprietary / private. Update this section if you intend to use an open-source license.