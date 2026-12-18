<?php

require __DIR__.'/offline_openssl_shim.php';
require __DIR__.'/../ACMECert.php';

use skoerfgen\ACMECert\ACMECert;

class OfflineSecretTestClient extends ACMECert {
	private $script;
	public $requests=0;
	public $failure_request=null;

	public function __construct($script){
		parent::__construct('https://example.com/directory');
		$this->script=$script;
	}

	protected function http_request($url,$data=null){
		$this->requests++;
		$step=array_shift($this->script);
		$method=$data===false?'HEAD':($data===null?'GET':'POST');
		if (
			$step===null ||
			$method!==$step[0] ||
			$url!==$step[1] ||
			parse_url($url,PHP_URL_HOST)!=='example.com'
		){
			$this->failure_request=array(
				'method'=>$method,
				'url'=>$url,
				'expected'=>($step===null?null:$step[0].' '.$step[1])
			);
			throw new RuntimeException('Unexpected offline request: '.$method.' '.$url);
		}
		if (isset($step[2]['headers']['replay-nonce'])){
			$this->nonce=$step[2]['headers']['replay-nonce'];
		}
		return $step[2];
	}
}

class ExposedACMECert extends ACMECert {
	public function getOpenSslError(){
		return $this->get_openssl_error();
	}
}

class DiagnosticOverrideClient extends OfflineSecretTestClient {
	public $diagnostic_calls=0;

	protected function get_openssl_error(){
		$this->diagnostic_calls++;
		return 'synthetic-overridden-diagnostic';
	}
}

class DelegatingDiagnosticOverrideClient extends OfflineSecretTestClient {
	public $diagnostic_calls=0;

	protected function get_openssl_error(){
		$this->diagnostic_calls++;
		return parent::get_openssl_error();
	}
}

class ThrowingDiagnosticClient extends ExposedACMECert {
	public $throw_diagnostic=true;

	protected function get_openssl_error(){
		if ($this->throw_diagnostic){
			$this->throw_diagnostic=false;
			throw new RuntimeException('synthetic diagnostic override failure');
		}
		return parent::get_openssl_error();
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

function response($status,$headers,$body){
	return array('code'=>$status,'headers'=>array_change_key_case($headers),'body'=>$body);
}

function issuanceScript(){
	return array(
		array('GET','https://example.com/directory',response(200,array(
			'Content-Type'=>'application/json'
		),array(
			'newNonce'=>'https://example.com/nonce',
			'newAccount'=>'https://example.com/account',
			'newOrder'=>'https://example.com/order'
		))),
		array('HEAD','https://example.com/nonce',response(200,array('Replay-Nonce'=>'nonce-1'),'')),
		array('POST','https://example.com/account',response(200,array(
			'Location'=>'https://example.com/account/1',
			'Replay-Nonce'=>'nonce-2'
		),array('status'=>'valid'))),
		array('POST','https://example.com/order',response(201,array(
			'Location'=>'https://example.com/order/1',
			'Replay-Nonce'=>'nonce-3'
		),array(
			'status'=>'ready',
			'authorizations'=>array(),
			'finalize'=>'https://example.com/finalize/1'
		))),
		array('POST','https://example.com/order/1',response(200,array(
			'Replay-Nonce'=>'nonce-4'
		),array(
			'status'=>'ready',
			'authorizations'=>array(),
			'finalize'=>'https://example.com/finalize/1'
		)))
	);
}

function captureMessage($callback){
	$message=null;
	set_error_handler(function(){ return true; });
	try {
		$callback();
	}catch(Exception $e){
		$message=$e->getMessage();
	}finally{
		restore_error_handler();
	}
	if ($message===null) throw new RuntimeException('Expected an exception');
	return $message;
}

function expect($condition,$name){
	if (!$condition) throw new RuntimeException($name);
}

function runTest($name,$test,&$failures){
	try {
		$test();
		echo 'PASS '.$name,"\n";
	}catch(Exception $e){
		$failures++;
		echo 'FAIL '.$name.': '.$e->getMessage(),"\n";
	}finally{
		unset($GLOBALS['offline_openssl_error_queue']);
		unset($GLOBALS['offline_openssl_error_calls']);
		unset($GLOBALS['offline_force_key_details_failure']);
	}
}

$failures=0;

runTest('invalid account key is absent from exception',function(){
	$secret='synthetic-account-key-marker';
	$client=new DelegatingDiagnosticOverrideClient(array());
	$GLOBALS['offline_openssl_error_queue']=array('synthetic-stale-openssl-error','synthetic-next-openssl-error');
	$GLOBALS['offline_openssl_error_calls']=0;
	$warning='synthetic-prior-warning-marker';
	@trigger_error($warning,E_USER_WARNING);
	$message=captureMessage(function()use($client,$secret){
		$client->loadAccountKey($secret);
	});
	expect($message==='Could not load account key','Account key diagnostic was not omitted: '.$message);
	expect(strpos($message,$secret)===false,'Account key was included in exception');
	expect(strpos($message,$warning)===false,'Unrelated PHP warning was included in key exception');
	expect(strpos($message,'synthetic-stale-openssl-error')===false,'OpenSSL diagnostic was included in account-key exception');
	expect($client->diagnostic_calls===1,'Account key error did not invoke the diagnostic override exactly once');
	expect($GLOBALS['offline_openssl_error_calls']===1,'Account key error did not consume exactly one OpenSSL error');
	expect($GLOBALS['offline_openssl_error_queue']===array('synthetic-next-openssl-error'),'Account key error consumed more than one OpenSSL error');
},$failures);

runTest('invalid domain key is absent from exception',function(){
	$secret='synthetic-domain-key-marker';
	$client=new DelegatingDiagnosticOverrideClient(array());
	$GLOBALS['offline_openssl_error_queue']=array('synthetic-stale-openssl-error','synthetic-next-openssl-error');
	$GLOBALS['offline_openssl_error_calls']=0;
	$message=captureMessage(function()use($client,$secret){
		$client->generateCSR($secret,array('example.com'));
	});
	expect($message==='Could not load domain key','Domain key diagnostic was not omitted: '.$message);
	expect(strpos($message,$secret)===false,'Domain key was included in exception');
	expect(strpos($message,'synthetic-stale-openssl-error')===false,'OpenSSL diagnostic was included in domain-key exception');
	expect($client->diagnostic_calls===1,'Domain key error did not invoke the diagnostic override exactly once');
	expect($GLOBALS['offline_openssl_error_calls']===1,'Domain key error did not consume exactly one OpenSSL error');
	expect($GLOBALS['offline_openssl_error_queue']===array('synthetic-next-openssl-error'),'Domain key error consumed more than one OpenSSL error');
},$failures);

runTest('invalid issuance input is absent from exception',function(){
	$secret='synthetic-issuance-key-marker';
	$client=new DelegatingDiagnosticOverrideClient(issuanceScript());
	$transport=$client;
	$client->setLogger(false);
	$client->loadAccountKey(makeKey());
	$GLOBALS['offline_openssl_error_queue']=array('synthetic-stale-openssl-error','synthetic-next-openssl-error');
	$GLOBALS['offline_openssl_error_calls']=0;
	$message=captureMessage(function()use($client,$secret){
		$client->getCertificateChain($secret,array(
			'example.com'=>array('challenge'=>'http-01')
		),function(){ return null; });
	});
	if (strpos($message,'Could not load Private Key or CSR')!==0){
		$category='other';
		if (strpos($message,'Order did not reach')===0) $category='order';
		if (strpos($message,'Unexpected offline request')===0){
			$request=$transport->failure_request;
			$category='transport '.$request['method'].' '.$request['url'].' expected '.($request['expected']===null?'no further request':$request['expected']);
		}
		throw new RuntimeException('Issuance failed before key validation: '.$category);
	}
	expect($message==='Could not load Private Key or CSR','Issuance diagnostic was not omitted: '.$message);
	expect(strpos($message,$secret)===false,'Issuance input was included in exception');
	expect(strpos($message,'synthetic-stale-openssl-error')===false,'OpenSSL diagnostic was included in issuance input exception');
	expect($client->diagnostic_calls===1,'Issuance input error did not invoke the diagnostic override exactly once');
	expect($GLOBALS['offline_openssl_error_calls']===1,'Issuance input error did not consume exactly one OpenSSL error');
	expect($GLOBALS['offline_openssl_error_queue']===array('synthetic-next-openssl-error'),'Issuance input error consumed more than one OpenSSL error');
	expect($transport->requests===5,'Unexpected offline request count: '.$transport->requests);
},$failures);

runTest('account key details failure consumes one OpenSSL error without diagnostics',function(){
	$client=new DelegatingDiagnosticOverrideClient(array());
	$client->loadAccountKey(makeKey());
	$GLOBALS['offline_force_key_details_failure']=true;
	$GLOBALS['offline_openssl_error_queue']=array('synthetic-stale-openssl-error','synthetic-next-openssl-error');
	$GLOBALS['offline_openssl_error_calls']=0;
	$message=captureMessage(function()use($client){
		$client->loadAccountKey(makeKey());
	});
	expect($message==='Could not get account key details','Account key details diagnostic was not omitted: '.$message);
	expect(strpos($message,'synthetic-stale-openssl-error')===false,'OpenSSL diagnostic was included in account-key-details exception');
	expect($client->diagnostic_calls===1,'Account key details error did not invoke the diagnostic override exactly once');
	expect($GLOBALS['offline_openssl_error_calls']===1,'Account key details error did not consume exactly one OpenSSL error');
	expect($GLOBALS['offline_openssl_error_queue']===array('synthetic-next-openssl-error'),'Account key details error consumed more than one OpenSSL error');
},$failures);

runTest('stale PHP warnings are absent from key errors',function(){
	$warning='synthetic-stale-warning-marker';
	@trigger_error($warning,E_USER_WARNING);
	$client=new ACMECert('https://example.com/directory');
	$message=captureMessage(function()use($client){
		$client->loadAccountKey('synthetic-invalid-account-key-marker');
	});
	expect(strpos($message,'Could not load account key')===0,'Account key error prefix changed');
	expect(strpos($message,$warning)===false,'Stale PHP warning was included in key exception');
},$failures);

runTest('throwing diagnostic overrides propagate on key errors',function(){
	$client=new ThrowingDiagnosticClient('https://example.com/directory');
	$message=captureMessage(function()use($client){
		$client->loadAccountKey('synthetic-invalid-account-key-marker');
	});
	expect($message==='synthetic diagnostic override failure','Throwing diagnostic override was not propagated: '.$message);
	expect($client->throw_diagnostic===false,'Key failure did not invoke the throwing diagnostic override');
},$failures);

runTest('non-delegating diagnostic override controls OpenSSL queue consumption',function(){
	$client=new DiagnosticOverrideClient(array());
	$GLOBALS['offline_openssl_error_queue']=array('synthetic-stale-openssl-error','synthetic-next-openssl-error');
	$GLOBALS['offline_openssl_error_calls']=0;
	$message=captureMessage(function()use($client){
		$client->loadAccountKey('synthetic-invalid-account-key-marker');
	});
	expect($message==='Could not load account key','Diagnostic override output was included in key exception: '.$message);
	expect($client->diagnostic_calls===1,'Non-delegating diagnostic override was not called exactly once');
	expect($GLOBALS['offline_openssl_error_calls']===0,'Non-delegating diagnostic override unexpectedly consumed an OpenSSL error');
	expect($GLOBALS['offline_openssl_error_queue']===array('synthetic-stale-openssl-error','synthetic-next-openssl-error'),'OpenSSL queue was changed despite non-delegating override');
},$failures);

runTest('successful account key loading does not invoke diagnostic override',function(){
	$client=new DiagnosticOverrideClient(array());
	$client->loadAccountKey(makeKey());
	expect($client->diagnostic_calls===0,'Successful key loading invoked the diagnostic override');
},$failures);

runTest('general OpenSSL diagnostics retain original formatting with an empty queue',function(){
	$client=new ExposedACMECert('https://example.com/directory');
	$marker='synthetic-stale-warning-marker';
	$GLOBALS['offline_openssl_error_queue']=array();
	$GLOBALS['offline_openssl_error_calls']=0;
	@trigger_error($marker,E_USER_WARNING);
	$message=$client->getOpenSslError();
	expect($message===$marker.' | ','Empty OpenSSL result changed the original diagnostic formatting: '.$message);
	expect($GLOBALS['offline_openssl_error_calls']===1,'Empty OpenSSL queue was not queried exactly once');
},$failures);

runTest('general OpenSSL diagnostics retain warning and OpenSSL error',function(){
	$client=new ExposedACMECert('https://example.com/directory');
	$warning='synthetic-stale-warning-marker';
	$error='synthetic-openssl-error';
	$GLOBALS['offline_openssl_error_queue']=array($error);
	$GLOBALS['offline_openssl_error_calls']=0;
	@trigger_error($warning,E_USER_WARNING);
	$message=$client->getOpenSslError();
	expect($message===$warning.' | '.$error,'General warning and OpenSSL diagnostics changed: '.$message);
	expect($GLOBALS['offline_openssl_error_calls']===1,'OpenSSL queue was not queried exactly once');
},$failures);

exit($failures===0?0:1);