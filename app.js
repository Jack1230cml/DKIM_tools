// Plesk / Passenger startup file. Passenger manages the listening socket.
const { createApp } = require('./server/http');
createApp().listen(process.env.PORT || 3000);
