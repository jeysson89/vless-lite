'use strict';

return {
	action_link: function() {
		let host = http.getenv('HTTP_HOST') || '192.168.1.1';
		host = replace(host, /:\d+$/, '');

		http.status(302, 'Found');
		http.header('Location', 'http://' + host + ':8080/');
	}
};
