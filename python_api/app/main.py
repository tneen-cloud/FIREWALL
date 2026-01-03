"""FastAPI main application"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.routes import router
from app.services.alerting import AlertingService, ConsoleAlertChannel

# Create FastAPI app
app = FastAPI(
    title="Advanced Defensive Firewall System",
    description="Modern firewall with stateful inspection, Layer 7 filtering, Zero-Trust, and WAF",
    version="0.1.0"
)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify allowed origins
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(router)

# Initialize alerting with console channel
from app.api.routes import alerting
alerting.add_channel(ConsoleAlertChannel())


@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "name": "Advanced Defensive Firewall System",
        "version": "0.1.0",
        "status": "running",
        "endpoints": {
            "api_docs": "/docs",
            "status": "/api/v1/status",
            "rules": "/api/v1/rules",
            "logs": "/api/v1/logs",
            "alerts": "/api/v1/alerts"
        }
    }


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8080)

