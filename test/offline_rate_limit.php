<?php

namespace Psr\Http\Client {
	interface ClientInterface {
		public function sendRequest($request);
	}
}

namespace Psr\Http\Message {
	interface RequestFactoryInterface {
		public function createRequest($method,$uri);
	}
}

namespace {
	use skoerfgen\ACMECert\ACMECert;
	use skoerfgen\ACMECert\ACME_Exception;

	require __DIR__.'/../ACMECert.php';

	class OfflineRequestBody {
		private $contents='';

		public function write($contents){
			$this->contents.=$contents;
		}
	}

	class OfflineRequest {
		public $method;
		public $uri;
		private $body;

		public function __construct($method,$uri){
			$this->method=$method;
			$this->uri=$uri;
			$this->body=new OfflineRequestBody();
		}

		public function withHeader($name,$value){
			return $this;
		}

		public function getBody(){
			return $this->body;
		}
	}

	class OfflineRequestFactory implements \Psr\Http\Message\RequestFactoryInterface {
		public function createRequest($method,$uri){
			return new OfflineRequest($method,$uri);
		}
	}

	class OfflineResponseBody {
		private $contents;

		public function __construct($contents){
			$this->contents=$contents;
		}

		public function __toString(){
			return $this->contents;
		}
	}

	class OfflineResponse {
		private $status;
		private $headers;
		private $body;

		public function __construct($status,$headers,$body){
			$this->status=$status;
			$this->headers=$headers;
			$this->body=new OfflineResponseBody($body);
		}

		public function getProtocolVersion(){
			return '1.1';
		}

		public function getStatusCode(){
			return $this->status;
		}

		public function getReasonPhrase(){
			return $this->status===201?'Created':($this->status===200?'OK':($this->status===429?'Too Many Requests':'Bad Request'));
		}

		public function getHeaders(){
			$headers=array();
			foreach($this->headers as $name=>$value){
				$headers[$name]=array($value);
			}
			return $headers;
		}

		public function getBody(){
			return $this->body;
		}
	}

	class ScriptedTransport implements \Psr\Http\Client\ClientInterface {
		private $script;
		public $requests=0;
		public $request_times=array();
		public $response_times=array();
		public $interrupt_sleep=false;

		public function __construct($script){
			$this->script=$script;
		}

		public function sendRequest($request){
			$this->requests++;
			$this->request_times[]=microtime(true);
			$step=array_shift($this->script);
			if (
				$step===null ||
				$request->method!==$step[0] ||
				$request->uri!==$step[1] ||
				parse_url($request->uri,PHP_URL_HOST)!=='example.com'
			){
				throw new RuntimeException('Unexpected offline request');
			}
			$this->response_times[]=microtime(true);
			$response=$step[2];
			$response_headers=$response->getHeaders();
			if ($this->interrupt_sleep && isset($response_headers['Retry-After'])){
				pcntl_alarm(1);
			}
			return $response;
		}
	}

	class OfflineScriptedClient extends ACMECert {
		public function __construct($directory){
			parent::__construct($directory);
		}

		public function pendingDelay(){
			$property=new ReflectionProperty('skoerfgen\\ACMECert\\ACMEv2','delay_until');
			if (PHP_VERSION_ID<80100) $property->setAccessible(true);
			return $property->getValue($this);
		}

		public function requestForTest($type,$payload=''){
			return $this->request($type,$payload);
		}
	}

	class LegacyFactoryClient extends OfflineScriptedClient {
		public $factory_calls=0;

		protected function create_ACME_Exception($type,$detail,$subproblems=array()){
			$this->factory_calls++;
			return new ACME_Exception($type,$detail,$subproblems);
		}
	}

class SlowFactoryClient extends LegacyFactoryClient {
	public $slow_factory=false;
	public $factory_delay=1100000;

	protected function create_ACME_Exception($type,$detail,$subproblems=array()){
		if ($this->slow_factory && $type==='urn:ietf:params:acme:error:rateLimited') usleep($this->factory_delay);
		return parent::create_ACME_Exception($type,$detail,$subproblems);
	}
}

function makeKey(){
	$key=openssl_pkey_new(array(
		'private_key_type'=>OPENSSL_KEYTYPE_RSA,
		'private_key_bits'=>2048
	));
	if ($key===false || !openssl_pkey_export($key,$pem)){
		throw new RuntimeException('Could not generate synthetic test key');
	}
	return $pem;
}

function directoryResponse(){
	return new OfflineResponse(200,array('Content-Type'=>'application/json'),json_encode(array(
		'newNonce'=>'https://example.com/nonce',
		'newAccount'=>'https://example.com/account',
		'newOrder'=>'https://example.com/order'
	)));
}

function nonceResponse($nonce){
	return new OfflineResponse(200,array('Replay-Nonce'=>$nonce),'');
}

function rateLimitResponse($retry_after=null,$status=429){
	$headers=array(
		'Content-Type'=>'application/problem+json',
		'Replay-Nonce'=>'nonce-2'
	);
	if ($retry_after!==null) $headers['Retry-After']=$retry_after;
	return problemResponse('urn:ietf:params:acme:error:rateLimited','Request rate limited',$status,$headers);
}

function successResponse($status,$headers,$body){
	if (!isset($headers['Content-Type'])) $headers['Content-Type']='application/json';
	return new OfflineResponse($status,$headers,json_encode($body));
}

function problemResponse($type,$detail,$status,$headers=array()){
	$headers['Content-Type']='application/problem+json';
	return new OfflineResponse($status,$headers,json_encode(array('type'=>$type,'detail'=>$detail)));
}

function clientWith($script,$class='OfflineScriptedClient'){
	$client=new $class('https://example.com/directory');
	$transport=new ScriptedTransport($script);
	$client->setHTTPHandler($transport,new OfflineRequestFactory());
	$client->setLogger(false);
	$client->loadAccountKey(makeKey());
	return array($client,$transport);
}

function expect($condition,$name){
	if (!$condition) throw new RuntimeException($name);
}

function runTest($name,$test,&$failures){
	try {
		$result=$test();
		echo ($result===false?'SKIP ':'PASS ').$name,"\n";
	}catch(Exception $e){
		$failures++;
		echo 'FAIL '.$name.': '.$e->getMessage(),"\n";
	}
}

$failures=0;
$base=array(
	array('GET','https://example.com/directory',directoryResponse()),
	array('HEAD','https://example.com/nonce',nonceResponse('nonce-1'))
);

runTest('direct directory rate limit retains its short pending wait',function(){
	list($client,$transport)=clientWith(array(
		array('GET','https://example.com/directory',rateLimitResponse('1')),
		array('GET','https://example.com/directory',directoryResponse()),
		array('POST','https://example.com/account',successResponse(201,array(
			'Location'=>'https://example.com/account/1',
			'Replay-Nonce'=>'nonce-3'
		),array('status'=>'valid')))
	));
	try {
		$client->register(true);
		expect(false,'Expected a directory rate-limit exception');
	}catch(ACME_Exception $e){
		expect($e->getType()==='urn:ietf:params:acme:error:rateLimited','Expected a directory rate-limit exception');
	}
	expect($transport->requests===1,'Directory rate limit caused an automatic replay');
	expect($client->pendingDelay()!==null,'Directory rate limit discarded its short pending wait');
	$client->register(true);
	expect($transport->requests===3,'Client reuse after a directory rate limit used unexpected requests');
	expect(
		$transport->request_times[1]-$transport->response_times[0]>=0.8,
		'Client reuse did not honor the directory rate-limit delay'
	);
},$failures);

runTest('nested nonce rate limit does not replay the account request',function(){
	list($client,$transport)=clientWith(array(
		array('GET','https://example.com/directory',directoryResponse()),
		array('HEAD','https://example.com/nonce',rateLimitResponse('1')),
		array('POST','https://example.com/account',successResponse(201,array(
			'Location'=>'https://example.com/account/1',
			'Replay-Nonce'=>'nonce-3'
		),array('status'=>'valid')))
	));
	try {
		$client->register(true);
		expect(false,'Expected a nested nonce rate-limit exception');
	}catch(ACME_Exception $e){
		expect($e->getType()==='urn:ietf:params:acme:error:rateLimited','Expected a nested nonce rate-limit exception');
	}
	expect($transport->requests===2,'Nested nonce rate limit replayed the account request');
	expect($client->pendingDelay()!==null,'Nested nonce rate limit discarded its short pending wait');
	expect(is_int($client->getRateLimitRetryAfterTimestamp()),'Nested nonce rate limit lost its scheduling timestamp');
	$client->register(true);
	expect($transport->requests===3,'Client reuse after a nested nonce rate limit used unexpected requests');
	expect(
		$transport->request_times[2]-$transport->response_times[1]>=0.8,
		'Client reuse did not honor the nested nonce rate-limit delay'
	);
},$failures);

runTest('nested account rate limit does not replay the outer order request',function(){
	list($client,$transport)=clientWith(array(
		array('GET','https://example.com/directory',directoryResponse()),
		array('HEAD','https://example.com/nonce',nonceResponse('nonce-1')),
		array('POST','https://example.com/account',rateLimitResponse('1')),
		array('POST','https://example.com/account',rateLimitResponse('1')),
		array('POST','https://example.com/account',successResponse(201,array(
			'Location'=>'https://example.com/account/1',
			'Replay-Nonce'=>'nonce-4'
		),array('status'=>'valid'))),
		array('POST','https://example.com/order',successResponse(201,array(
			'Replay-Nonce'=>'nonce-5'
		),array('status'=>'pending')))
	));
	try {
		$client->requestForTest('newOrder',array());
		expect(false,'Expected a nested account rate-limit exception');
	}catch(ACME_Exception $e){
		expect($e->getType()==='urn:ietf:params:acme:error:rateLimited','Expected a nested account rate-limit exception');
	}
	expect($transport->requests===4,'Nested account rate limit replayed the outer order request');
},$failures);

runTest('long Retry-After stops before replay',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse('600'))
	)));
	try {
		$client->register(true);
		expect(false,'Expected a rate-limit exception');
	}catch(ACME_Exception $e){
		expect($e->getType()==='urn:ietf:params:acme:error:rateLimited','Expected a rate-limit exception');
	}
	expect($transport->requests===3,'Rate-limited request was replayed');
},$failures);

runTest('disabled automatic retry exposes short deadline and waits on client reuse',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse('1')),
		array('POST','https://example.com/account',successResponse(201,array(
			'Location'=>'https://example.com/account/1',
			'Replay-Nonce'=>'nonce-3'
		),array('status'=>'valid')))
	)));
	$client->setAutomaticRateLimitRetries(false);
	try {
		$client->register(true);
		expect(false,'Expected a rate-limit exception with automatic retries disabled');
	}catch(ACME_Exception $e){
		expect($e->getType()==='urn:ietf:params:acme:error:rateLimited','Expected a rate-limit exception');
	}
	expect($transport->requests===3,'Disabled automatic retry sent another request');
	expect(is_int($client->getRateLimitRetryAfterTimestamp()),'Disabled automatic retry did not expose its deadline');
	expect($client->pendingDelay()!==null,'Disabled automatic retry discarded the short pending delay');
	$result=$client->register(true);
	expect($result['status']==='valid','Client reuse failed after automatic retry was disabled');
	expect($transport->requests===4,'Client reuse caused an unexpected request');
	expect(
		$transport->request_times[3]-$transport->response_times[2]>=0.8,
		'Client reuse did not honor the pending short delay'
	);
	expect($client->getRateLimitRetryAfterTimestamp()===null,'Retry deadline was not reset on client reuse');
},$failures);

runTest('disabled automatic retry preserves long-delay scheduling metadata',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse('600'))
	)));
	$client->setAutomaticRateLimitRetries(false);
	try {
		$client->register(true);
		expect(false,'Expected a long rate-limit exception');
	}catch(ACME_Exception $e){
		expect($e->getType()==='urn:ietf:params:acme:error:rateLimited','Expected a rate-limit exception');
	}
	expect($transport->requests===3,'Long rate limit caused an automatic replay');
	expect(is_int($client->getRateLimitRetryAfterTimestamp()),'Long delay metadata was unavailable');
	expect($client->pendingDelay()===null,'Long delay was retained as a client-side wait');
},$failures);

runTest('automatic rate-limit retry can be enabled again',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse('1')),
		array('POST','https://example.com/account',successResponse(201,array(
			'Location'=>'https://example.com/account/1',
			'Replay-Nonce'=>'nonce-3'
		),array('status'=>'valid')))
	)));
	$client->setAutomaticRateLimitRetries(false);
	$client->setAutomaticRateLimitRetries(true);
	$result=$client->register(true);
	expect($result['status']==='valid','Re-enabled automatic retry did not recover');
	expect($transport->requests===4,'Re-enabled automatic retry did not retry exactly once');
},$failures);

runTest('invalid automatic retry setting leaves the previous value unchanged',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse('1'))
	)));
	$client->setAutomaticRateLimitRetries(false);
	$threw=false;
	try {
		$client->setAutomaticRateLimitRetries('false');
	}catch(Exception $e){
		$threw=true;
	}
	expect($threw,'Invalid automatic retry setting was accepted');
	try {
		$client->register(true);
		expect(false,'Expected a rate-limit exception after invalid setting');
	}catch(ACME_Exception $e){
		expect($e->getType()==='urn:ietf:params:acme:error:rateLimited','Expected a rate-limit exception');
	}
	expect($transport->requests===3,'Invalid setting changed the disabled retry behavior');
},$failures);

runTest('300-second Retry-After stops before replay',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse('300'))
	)));
	try {
		$client->register(true);
		expect(false,'Expected a rate-limit exception');
	}catch(ACME_Exception $e){
		expect($e->getType()==='urn:ietf:params:acme:error:rateLimited','Expected a rate-limit exception');
	}
	expect($transport->requests===3,'Rate-limited request was replayed at the 300-second boundary');
	expect($client->pendingDelay()===null,'300-second delay remained on the client');
},$failures);

runTest('invalid Retry-After does not permit replay',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse('not-a-date'))
	)));
	try {
		$client->register(true);
		expect(false,'Expected a rate-limit exception');
	}catch(ACME_Exception $e){
		expect($e->getType()==='urn:ietf:params:acme:error:rateLimited','Expected rate-limit exception');
	}
	expect($transport->requests===3,'Rate-limited request was replayed');
	expect($client->getRateLimitRetryAfterTimestamp()===null,'Invalid Retry-After exposed a retry timestamp');
},$failures);

runTest('missing Retry-After does not permit replay',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse())
	)));
	try {
		$client->register(true);
		expect(false,'Expected a rate-limit exception');
	}catch(ACME_Exception $e){
		expect($e->getType()==='urn:ietf:params:acme:error:rateLimited','Expected rate-limit exception');
	}
	expect($transport->requests===3,'Rate-limited request was replayed');
	expect($client->getRateLimitRetryAfterTimestamp()===null,'Missing Retry-After exposed a retry timestamp');
},$failures);

runTest('overflowing Retry-After does not permit replay',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse('999999999999999999999999'))
	)));
	try {
		$client->register(true);
		expect(false,'Expected a rate-limit exception');
	}catch(ACME_Exception $e){
		expect($e->getType()==='urn:ietf:params:acme:error:rateLimited','Expected rate-limit exception');
	}
	expect($transport->requests===3,'Rate-limited request was replayed');
	expect($client->getRateLimitRetryAfterTimestamp()===null,'Unrepresentable Retry-After exposed an unsafe deadline');
},$failures);

runTest('HTTP-date Retry-After exposes a conservative timestamp',function()use($base){
	$retry_after_time=time()+600;
	$retry_after=gmdate('D, d M Y H:i:s',$retry_after_time).' GMT';
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse($retry_after))
	)));
	try {
		$client->register(true);
		expect(false,'Expected a rate-limit exception');
	}catch(ACME_Exception $e){
		expect($e->getType()==='urn:ietf:params:acme:error:rateLimited','Expected a rate-limit exception');
	}
	$deadline=$client->getRateLimitRetryAfterTimestamp();
	expect(is_int($deadline),'Expected an integer retry timestamp');
	expect($deadline>=$retry_after_time,'Retry timestamp preceded the HTTP-date deadline');
	expect($deadline<=$retry_after_time+2,'Retry timestamp exceeded the conservative safety margin');
	expect($transport->requests===3,'HTTP-date Retry-After caused an automatic replay');
},$failures);

runTest('short valid delay retries after the deadline and retains factory overrides',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse('1')),
		array('POST','https://example.com/account',successResponse(201,array(
			'Location'=>'https://example.com/account/1',
			'Replay-Nonce'=>'nonce-3'
		),array('status'=>'valid')))
	)),'LegacyFactoryClient');
	$result=$client->register(true);
	expect($result['status']==='valid','Expected recovery after a short delay');
	expect($transport->requests===4,'Expected exactly one safe retry');
	expect(
		$transport->request_times[3]-$transport->response_times[2]>=0.8,
		'Automatic retry did not wait for the short Retry-After delay'
	);
	expect($client->factory_calls===1,'The custom exception factory was bypassed');
},$failures);

runTest('short delay remains eligible when exception creation crosses its deadline',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse('1')),
		array('POST','https://example.com/account',successResponse(201,array(
			'Location'=>'https://example.com/account/1',
			'Replay-Nonce'=>'nonce-3'
		),array('status'=>'valid')))
	)),'SlowFactoryClient');
	$client->slow_factory=true;
	$result=$client->register(true);
	expect($result['status']==='valid','The elapsed short delay suppressed the safe retry');
	expect($transport->requests===4,'Expected one retry after slow exception creation');
},$failures);

runTest('rate-limit retry waits through interrupted sleep',function()use($base){
	if (!function_exists('pcntl_async_signals') || !function_exists('pcntl_alarm') || !function_exists('pcntl_signal')) return false;
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse('2')),
		array('POST','https://example.com/account',successResponse(201,array(
			'Location'=>'https://example.com/account/1',
			'Replay-Nonce'=>'nonce-3'
		),array('status'=>'valid')))
	)));
	$transport->interrupt_sleep=true;
	$signal_count=0;
	pcntl_async_signals(true);
	pcntl_signal(SIGALRM,function()use(&$signal_count){ $signal_count++; });
	try {
		$client->register(true);
	}finally{
		pcntl_alarm(0);
		pcntl_signal(SIGALRM,SIG_DFL);
	}
	expect($transport->requests===4,'Expected one retry after interrupted sleep');
	expect($signal_count===1,'The rate-limit wait was not interrupted by the scheduled signal');
	expect(
		$transport->request_times[3]-$transport->response_times[2]>=1.8,
		'Retry did not wait through the complete Retry-After delay after interrupted sleep'
	);
},$failures);

runTest('long Retry-After is exposed and reset when the client is reused',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse('600')),
		array('POST','https://example.com/account',successResponse(201,array(
			'Location'=>'https://example.com/account/1',
			'Replay-Nonce'=>'nonce-3'
		),array('status'=>'valid')))
	)));
	$before=time();
	try {
		$client->register(true);
		expect(false,'Expected long rate-limit failure');
	}catch(ACME_Exception $e){
		expect($e->getType()==='urn:ietf:params:acme:error:rateLimited','Expected rate-limit exception');
	}
	$after=time();
	$deadline=$client->getRateLimitRetryAfterTimestamp();
	expect(is_int($deadline),'Long Retry-After did not expose a timestamp');
	expect($deadline>=$before+601,'Retry timestamp was not conservative');
	expect($deadline<=$after+601,'Retry timestamp was unexpectedly far in the future');
	expect($client->pendingDelay()===null,'Unsafe delay remained on the client');
	$result=$client->register(true);
	expect($result['status']==='valid','Client could not be reused after rate limit');
	expect($transport->requests===4,'Client reuse caused an unexpected request');
	expect($client->getRateLimitRetryAfterTimestamp()===null,'Retry timestamp was not reset on the next HTTP request');
},$failures);

runTest('second short rate limit remains delayed for client reuse',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse('1')),
		array('POST','https://example.com/account',rateLimitResponse('1')),
		array('POST','https://example.com/account',successResponse(201,array(
			'Location'=>'https://example.com/account/1',
			'Replay-Nonce'=>'nonce-3'
		),array('status'=>'valid')))
	)));
	try {
		$client->register(true);
		expect(false,'Expected the second rate-limit error');
	}catch(ACME_Exception $e){
		expect($e->getType()==='urn:ietf:params:acme:error:rateLimited','Expected rate-limit exception');
	}
	expect($client->pendingDelay()!==null,'The second short delay was discarded');
	expect(is_int($client->getRateLimitRetryAfterTimestamp()),'Second rate-limit deadline was not exposed');
	$result=$client->register(true);
	expect($result['status']==='valid','Client reuse failed after the second rate limit');
	expect($transport->requests===5,'Client reuse caused an unexpected request');
	expect($client->getRateLimitRetryAfterTimestamp()===null,'Retry timestamp was not reset on the next HTTP request');
	expect(
		$transport->request_times[4]-$transport->response_times[3]>=0.8,
		'Client reuse did not honor the second Retry-After delay'
	);
},$failures);

runTest('missing Retry-After clears eligibility from the previous response',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse('1')),
		array('POST','https://example.com/account',rateLimitResponse())
	)));
	try {
		$client->register(true);
		expect(false,'Expected the second rate-limit exception');
	}catch(ACME_Exception $e){
		expect($e->getType()==='urn:ietf:params:acme:error:rateLimited','Expected a rate-limit exception');
	}
	expect($transport->requests===4,'A previous Retry-After eligibility caused another replay');
	expect($client->pendingDelay()===null,'Missing Retry-After retained pending delay state');
	expect($client->getRateLimitRetryAfterTimestamp()===null,'Missing Retry-After retained a previous deadline');
},$failures);

runTest('zero Retry-After does not replay immediately',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse('0'))
	)));
	try {
		$client->register(true);
		expect(false,'Expected zero-delay rate-limit failure');
	}catch(ACME_Exception $e){
		expect($e->getType()==='urn:ietf:params:acme:error:rateLimited','Expected rate-limit exception');
	}
	expect($transport->requests===3,'Zero delay was replayed immediately');
	expect($client->pendingDelay()===null,'Zero-delay state was not cleared');
	expect($client->getRateLimitRetryAfterTimestamp()===null,'Zero Retry-After exposed an ambiguous timestamp');
},$failures);

runTest('normal account registration succeeds without extra requests',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',successResponse(201,array(
			'Location'=>'https://example.com/account/1',
			'Replay-Nonce'=>'nonce-2'
		),array('status'=>'valid')))
	)));
	$result=$client->register(true);
	expect($result['status']==='valid','Expected ordinary registration success');
	expect($transport->requests===3,'Normal success changed the request count');
},$failures);

runTest('Retry-After on successful response remains available to the next request',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',successResponse(201,array(
			'Location'=>'https://example.com/account/1',
			'Replay-Nonce'=>'nonce-2',
			'Retry-After'=>'2'
		),array('status'=>'valid'))),
		array('POST','https://example.com/account/1',successResponse(200,array(
			'Replay-Nonce'=>'nonce-3'
		),array('status'=>'valid')))
	)));
	$client->register(true);
	expect($client->getRateLimitRetryAfterTimestamp()===null,'Successful Retry-After was reported as a rate-limit deadline');
	$result=$client->update();
	expect($result['status']==='valid','Expected account update success');
	expect(
		$transport->request_times[3]-$transport->response_times[2]>=0.8,
		'Following request ignored successful Retry-After'
	);
	expect($transport->requests===4,'Successful Retry-After caused unexpected requests');
},$failures);

runTest('ordinary interrupted Retry-After wait is not extended',function()use($base){
	if (!function_exists('pcntl_async_signals') || !function_exists('pcntl_alarm') || !function_exists('pcntl_signal')) return false;
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',successResponse(201,array(
			'Location'=>'https://example.com/account/1',
			'Replay-Nonce'=>'nonce-2',
			'Retry-After'=>'4'
		),array('status'=>'valid'))),
		array('POST','https://example.com/account/1',successResponse(200,array(
			'Replay-Nonce'=>'nonce-3'
		),array('status'=>'valid')))
	)));
	$transport->interrupt_sleep=true;
	$signal_count=0;
	pcntl_async_signals(true);
	pcntl_signal(SIGALRM,function()use(&$signal_count){ $signal_count++; });
	try {
		$client->register(true);
		$client->update();
	}finally{
		pcntl_alarm(0);
		pcntl_signal(SIGALRM,SIG_DFL);
	}
	$elapsed=$transport->request_times[3]-$transport->response_times[2];
	expect($signal_count===1,'The ordinary wait was not interrupted by the scheduled signal');
	expect($elapsed>=0.8,'Expected the ordinary sleep to be interrupted');
	expect($elapsed<2.5,'Ordinary interrupted wait was extended to the full Retry-After deadline');
	expect($transport->requests===4,'Ordinary Retry-After caused unexpected requests');
},$failures);

runTest('rate limit at HTTP 400 also stops before replay',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',rateLimitResponse('600',400))
	)));
	try {
		$client->register(true);
		expect(false,'Expected a rate-limit exception');
	}catch(ACME_Exception $e){
		expect($e->getType()==='urn:ietf:params:acme:error:rateLimited','Expected a rate-limit exception');
	}
	expect($transport->requests===3,'Rate-limited request was replayed');
},$failures);

runTest('badNonce continues to retry once when automatic rate-limit retries are disabled',function()use($base){
	list($client,$transport)=clientWith(array_merge($base,array(
		array('POST','https://example.com/account',problemResponse(
			'urn:ietf:params:acme:error:badNonce','Nonce rejected',400,array('Replay-Nonce'=>'nonce-2')
		)),
		array('POST','https://example.com/account',successResponse(201,array(
			'Location'=>'https://example.com/account/1',
			'Replay-Nonce'=>'nonce-3'
		),array('status'=>'valid')))
	)));
	$client->setAutomaticRateLimitRetries(false);
	$result=$client->register(true);
	expect($result['status']==='valid','Expected registration success after badNonce');
	expect($transport->requests===4,'badNonce retry behavior changed');
},$failures);

exit($failures===0?0:1);
}