VAJRA AgentShield dashboard integration

1. Extract the dashboard folder from this ZIP into your existing D:\VAJRA project root.
2. Your project should contain D:\VAJRA\backend and D:\VAJRA\dashboard.
3. Open two terminals.
4. In terminal 1, from D:\VAJRA run: uvicorn backend.main:app --reload
5. In terminal 2, run: cd D:\VAJRA\dashboard
6. Run: npm install
7. Run: npm run dev
8. Open the dashboard URL printed by Vite.
9. In the dashboard top bar, click Backend, enter http://127.0.0.1:8000, click Test connection, then Save.

The original dashboard styling has been retained. This ZIP contains the updated frontend only; it does not replace your backend or Git repository.

Validation note: dependency installation timed out in the packaging environment, so a production build and browser-based end-to-end run could not be confirmed here. Install dependencies locally and run npm run build and npm test before merging.
