// Copyright (c) 2025 Fraunhofer AISEC
// Fraunhofer-Gesellschaft zur Foerderung der angewandten Forschung e.V.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
)

var categoryCheck = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)

type server struct {
	addr            string
	db              *Db
	token           []byte
	debug           bool
	categories      []Category
	defaultCategory string
}

func newServer(c *Config) (*server, error) {
	db, err := NewDb(c.Database.Path, c.Database.MaxRowsPerProver, c.Database.MaxRows,
		c.Categories.Default)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize database: %w", err)
	}

	var token []byte
	if c.Http.Token != "" {
		token, err = os.ReadFile(c.Http.Token)
		if err != nil {
			return nil, fmt.Errorf("failed to read token file: %w", err)
		}
	}

	return &server{
		addr:            c.Http.Address,
		db:              db,
		token:           token,
		debug:           c.Http.Debug,
		categories:      c.Categories.List,
		defaultCategory: c.Categories.Default,
	}, nil
}

func (s *server) knownCategory(id string) bool {
	for _, cat := range s.categories {
		if cat.Id == id {
			return true
		}
	}
	return false
}

// resolveCategory validates the category parameter of a request, falling back
// to the given category if it is absent
func (s *server) resolveCategory(c *gin.Context, fallback string) (string, error) {
	category := c.Query("category")
	if category == "" {
		return fallback, nil
	}
	if !categoryCheck.MatchString(category) || !s.knownCategory(category) {
		return "", fmt.Errorf("unknown category %q", category)
	}
	return category, nil
}

// withCategory resolves the category of a request and rejects unknown ones
func (s *server) withCategory(fallback string, handler func(*gin.Context, string)) gin.HandlerFunc {
	return func(c *gin.Context) {
		category, err := s.resolveCategory(c, fallback)
		if err != nil {
			msg := fmt.Sprintf("Invalid request: %v", err)
			c.IndentedJSON(http.StatusBadRequest, gin.H{"message": msg})
			log.Warn(msg)
			return
		}
		handler(c, category)
	}
}

func (s *server) handleGetCategories(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"default":    s.defaultCategory,
		"categories": s.categories,
	})
}

func (s *server) serve() error {
	defer s.db.Close()

	if s.debug {
		gin.SetMode(gin.DebugMode)
	} else {
		gin.SetMode(gin.ReleaseMode)
	}

	router := gin.Default()

	router.SetTrustedProxies([]string{"127.0.0.1", "::1"})

	router.Use(cors.New(cors.Config{
		AllowOrigins:  []string{"*"},
		AllowMethods:  []string{"GET", "POST"},
		ExposeHeaders: []string{"Content-Length"},
	}))

	// An absent category matches all categories on queries and selects the
	// default category on inserts
	get := func(h func(*gin.Context, *Db, string)) gin.HandlerFunc {
		return s.withCategory("", func(c *gin.Context, category string) {
			h(c, s.db, category)
		})
	}
	post := func(h func(*gin.Context, *Db, []byte, string)) gin.HandlerFunc {
		return s.withCategory(s.defaultCategory, func(c *gin.Context, category string) {
			h(c, s.db, s.token, category)
		})
	}

	router.GET("/categories", s.handleGetCategories)
	router.GET("/statistics", get(getStatistics))
	router.GET("/results", get(getResults))
	router.POST("/results", post(postResult))
	router.GET("/envelopes/:name", get(getEnvelopesByName))
	router.GET("/results/:name/latest", get(getLatestResult))
	router.GET("/resultsbyid/:id", get(getResultById))
	router.GET("/latestresults", get(getLatestResults))
	router.GET("/devices", get(getDevices))
	router.GET("/ocsf-detection-finding", get(getOcsfFindings))
	router.POST("/ocsf-detection-finding", post(postOcsfFinding))
	router.POST("/network-events", post(postNetworkEvent))
	router.GET("/network-events", get(getNetworkEvents))
	router.GET("/network-graph", get(getNetworkGraph))

	log.Infof("Listening on %v", s.addr)
	if err := router.Run(s.addr); err != nil {
		return fmt.Errorf("failed to serve: %w", err)
	}
	return nil
}

// getStatistics retrieves the headers of all results for generic evaluation
func getStatistics(c *gin.Context, db *Db, category string) {

	log.Trace("in GET /statistics")

	// Query results from database
	results, err := db.GetAllStatistics(category)
	if err != nil {
		msg := fmt.Sprintf("failed to retrieve statistics: %v", err)
		c.IndentedJSON(http.StatusInternalServerError, gin.H{"message": msg})
		log.Warn(msg)
		return
	}

	// Send back results
	c.JSON(http.StatusOK, results)

	log.Tracef("Finished returning %v result statistics", len(results))
}

// getResults responds with the list of all results as JSON
func getResults(c *gin.Context, db *Db, category string) {

	log.Trace("in GET /results")

	// Query results from database
	results, err := db.GetAllResults(category)
	if err != nil {
		msg := fmt.Sprintf("failed to retrieve results: %v", err)
		c.IndentedJSON(http.StatusInternalServerError, gin.H{"message": msg})
		log.Warn(msg)
		return
	}

	// Send back results
	c.JSON(http.StatusOK, results)

	log.Tracef("Finished returning %v results", len(results))
}

// getEnvelopesByName responds with the envelopes (without result)
func getEnvelopesByName(c *gin.Context, db *Db, category string) {

	name, err := getName(c)
	if err != nil {
		c.IndentedJSON(http.StatusBadRequest, gin.H{"message": fmt.Sprintf("%v", err)})
		return
	}

	// Get device from database
	results, err := db.GetEnvelopesByProver(name, category)
	if err != nil {
		msg := fmt.Sprintf("Failed to retrieve results: %v", err)
		c.IndentedJSON(http.StatusInternalServerError, gin.H{"message": msg})
		log.Warn(msg)
		return
	}

	if len(results) == 0 {
		msg := fmt.Sprintf("No results for prover %v", name)
		c.IndentedJSON(http.StatusNotFound, gin.H{"message": msg})
		log.Debug(msg)
		return
	}

	c.IndentedJSON(http.StatusOK, results)
}

// getLatestResults returns an overview of the latest result of each device
func getLatestResults(c *gin.Context, db *Db, category string) {

	log.Trace("in GET /latestresults")

	// Query results from database
	results, err := db.GetLatestResults(category)
	if err != nil {
		msg := fmt.Sprintf("failed to retrieve latest results: %v", err)
		c.IndentedJSON(http.StatusInternalServerError, gin.H{"message": msg})
		log.Warn(msg)
		return
	}

	log.Trace("Returning latest results..")

	// Send back results
	c.JSON(http.StatusOK, results)

	log.Tracef("Finished returning %v latest results", len(results))
}

// getLatestResult responds with the latest result for the specified device
func getLatestResult(c *gin.Context, db *Db, category string) {

	name, err := getName(c)
	if err != nil {
		c.IndentedJSON(http.StatusBadRequest, gin.H{"message": fmt.Sprintf("%v", err)})
		return
	}

	// Get latest result from database
	result, err := db.GetLatestResult(name, category)
	if err != nil {
		msg := fmt.Sprintf("Failed to retrieve result: %v", err)
		c.IndentedJSON(http.StatusInternalServerError, gin.H{"message": msg})
		log.Warn(msg)
		return
	}

	if len(result) == 0 {
		msg := fmt.Sprintf("Failed to find result ID %v", name)
		c.IndentedJSON(http.StatusNotFound, gin.H{"message": msg})
		log.Debug(msg)
		return
	} else if len(result) > 1 {
		msg := fmt.Sprintf("Invalid number of results %v for %v", len(result), name)
		c.IndentedJSON(http.StatusNotFound, gin.H{"message": msg})
		log.Debug(msg)
		return
	}

	c.JSON(http.StatusOK, result[0])

}

// postResult adds a result from JSON
func postResult(c *gin.Context, db *Db, token []byte, category string) {

	err := authorize(c.Request, token)
	if err != nil {
		msg := fmt.Sprintf("Unauthorized request: %v", err)
		log.Warnf("%v", msg)
		c.IndentedJSON(http.StatusUnauthorized, gin.H{"message": msg})
		return
	}

	res := new(any)

	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		msg := fmt.Sprintf("Failed to read body: %v", err)
		c.IndentedJSON(http.StatusBadRequest, gin.H{"message": msg})
		log.Warn(msg)
		return
	}

	// Store device in database
	err = db.InsertResult(body, category)
	if err != nil {
		msg := fmt.Sprintf("Failed to insert data into DB: %v", err)
		c.IndentedJSON(http.StatusInternalServerError, gin.H{"message": msg})
		log.Warn(msg)
		return
	}

	c.JSON(http.StatusCreated, res)
}

// getOcsfFindings returns all stored OCSF detection findings
func getOcsfFindings(c *gin.Context, db *Db, category string) {

	log.Trace("in GET /ocsf-detection-finding")

	results, err := db.GetAllOcsfFindings(category)
	if err != nil {
		msg := fmt.Sprintf("failed to retrieve OCSF findings: %v", err)
		c.IndentedJSON(http.StatusInternalServerError, gin.H{"message": msg})
		log.Warn(msg)
		return
	}

	c.JSON(http.StatusOK, results)

	log.Tracef("Finished returning %v OCSF findings", len(results))
}

// postOcsfFinding adds an OCSF detection finding from JSON
func postOcsfFinding(c *gin.Context, db *Db, token []byte, category string) {

	err := authorize(c.Request, token)
	if err != nil {
		msg := fmt.Sprintf("Unauthorized request: %v", err)
		log.Warnf("%v", msg)
		c.IndentedJSON(http.StatusUnauthorized, gin.H{"message": msg})
		return
	}

	res := new(any)

	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		msg := fmt.Sprintf("Failed to read body: %v", err)
		c.IndentedJSON(http.StatusBadRequest, gin.H{"message": msg})
		log.Warn(msg)
		return
	}

	err = db.InsertOcsfFinding(body, category)
	if err != nil {
		msg := fmt.Sprintf("Failed to insert OCSF finding into DB: %v", err)
		c.IndentedJSON(http.StatusInternalServerError, gin.H{"message": msg})
		log.Warn(msg)
		return
	}

	c.JSON(http.StatusCreated, res)
}

// postNetworkEvent adds a network event from JSON
func postNetworkEvent(c *gin.Context, db *Db, token []byte, category string) {

	err := authorize(c.Request, token)
	if err != nil {
		msg := fmt.Sprintf("Unauthorized request: %v", err)
		log.Warnf("%v", msg)
		c.IndentedJSON(http.StatusUnauthorized, gin.H{"message": msg})
		return
	}

	res := new(any)

	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		msg := fmt.Sprintf("Failed to read body: %v", err)
		c.IndentedJSON(http.StatusBadRequest, gin.H{"message": msg})
		log.Warn(msg)
		return
	}

	err = db.InsertNetworkEvent(body, category)
	if err != nil {
		msg := fmt.Sprintf("Failed to insert network event into DB: %v", err)
		c.IndentedJSON(http.StatusInternalServerError, gin.H{"message": msg})
		log.Warn(msg)
		return
	}

	c.JSON(http.StatusCreated, res)
}

// getNetworkEvents returns all stored network events
func getNetworkEvents(c *gin.Context, db *Db, category string) {

	log.Trace("in GET /network-events")

	results, err := db.GetAllNetworkEvents(category)
	if err != nil {
		msg := fmt.Sprintf("failed to retrieve network events: %v", err)
		c.IndentedJSON(http.StatusInternalServerError, gin.H{"message": msg})
		log.Warn(msg)
		return
	}

	c.JSON(http.StatusOK, results)

	log.Tracef("Finished returning %v network events", len(results))
}

// getNetworkGraph returns the latest event per (verifier, prover) pair for graph visualization
func getNetworkGraph(c *gin.Context, db *Db, category string) {

	log.Trace("in GET /network-graph")

	results, err := db.GetNetworkGraph(category)
	if err != nil {
		msg := fmt.Sprintf("failed to retrieve network graph: %v", err)
		c.IndentedJSON(http.StatusInternalServerError, gin.H{"message": msg})
		log.Warn(msg)
		return
	}

	c.JSON(http.StatusOK, results)

	log.Tracef("Finished returning network graph with %v edges", len(results))
}

// getResultById gets a result by its ID
func getResultById(c *gin.Context, db *Db, category string) {

	id, err := getId(c)
	if err != nil {
		c.IndentedJSON(http.StatusBadRequest, gin.H{"message": fmt.Sprintf("%v", err)})
		return
	}

	// Get latest result from database
	result, err := db.GetResultById(id, category)
	if err != nil {
		msg := fmt.Sprintf("Failed to retrieve result: %v", err)
		c.IndentedJSON(http.StatusInternalServerError, gin.H{"message": msg})
		log.Warn(msg)
		return
	}

	if len(result) != 1 {
		msg := fmt.Sprintf("Invalid number of results %v for id %v", len(result), id)
		c.IndentedJSON(http.StatusNotFound, gin.H{"message": msg})
		log.Debug(msg)
		return
	}

	c.JSON(http.StatusOK, result[0])
}

// getDevices returns a list of all devices for which there is a report stored in the database
func getDevices(c *gin.Context, db *Db, category string) {

	// Get device names from database
	result, err := db.GetDeviceNames(category)
	if err != nil {
		msg := fmt.Sprintf("Failed to retrieve device names: %v", err)
		c.IndentedJSON(http.StatusInternalServerError, gin.H{"message": msg})
		log.Warn(msg)
		return
	}

	if len(result) == 0 {
		msg := "No device names found"
		c.IndentedJSON(http.StatusNotFound, gin.H{"message": msg})
		log.Debug(msg)
		return
	}

	c.JSON(http.StatusOK, result)
}

func authorize(req *http.Request, refToken []byte) error {

	// Authorization is optional and must be configured
	if refToken == nil {
		return nil
	}

	authHeader := req.Header.Get("Authorization")
	if authHeader == "" || !strings.HasPrefix(authHeader, "Bearer ") {
		return fmt.Errorf("missing or invalid authorization header")
	}

	presentedToken := strings.TrimPrefix(authHeader, "Bearer ")
	presentedToken = strings.TrimSpace(presentedToken)

	if !strings.EqualFold(string(refToken), presentedToken) {
		return fmt.Errorf("failed to verify authorization token")
	}

	return nil
}

func getId(c *gin.Context) (string, error) {
	id := c.Param("id")
	idCheck := regexp.MustCompile(`^[0-9a-fA-F]+$`)
	if !idCheck.MatchString(id) {
		msg := "id must be a valid hex string"
		log.Warn(msg)
		return "", fmt.Errorf("%v", msg)
	}
	return id, nil
}

func getName(c *gin.Context) (string, error) {
	name := c.Param("name")
	nameCheck := regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
	if !nameCheck.MatchString(name) {
		msg := "name must be URL-safe (A-Z a-z 0-9 . _ ~ -)"
		log.Warn(msg)
		return "", fmt.Errorf("%v", msg)
	}
	return name, nil
}
